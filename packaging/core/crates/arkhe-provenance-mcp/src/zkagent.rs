//! Contrato Rust para verificação offline de pacotes `.zkagent` contra
//! `trust.json` e provas de inclusão `AKG-MMR-v2` do kit de auditoria.
//!
//! ## Contrato de Despacho (`arkhe-provenance-mcp verify-zkagent`)
//!
//! O subcomando `verify-zkagent` aceita exatamente dois formatos mutuamente exclusivos,
//! sem colisão de schema e com fechamento estrito (*fail-closed*):
//!
//! 1. **Wire canônico (`"arkhe-zkagent/v1"`)**: envelope binário enquadrado pelo prefixo
//!    mágico [`ZKAGENT_MAGIC`] (`ARKHE:ZKAGENT:v1`) seguido de objeto JSON de 6 chaves
//!    (`schema`, `version`, `metadata`, `io_commitments`, `afir_mmr`, `snark`), decodificado
//!    diretamente por [`arkhe_verify_core::zkagent::decode_zkagent_bytes`].
//! 2. **Bundle interno (`"arkhe-zkagent-bundle/v1"`)**: objeto JSON puro de 7 chaves
//!    ([`ZkAgentBundle`]: `schema`, `agent_id`, `receipt`, `receipt_envelope`,
//!    `mmr_root_hex`, `mmr_proof`, `workload_identity`), sem prefixo mágico binário.
//!
//! Payloads misturados entre os dois schemas, envelopes `"arkhe-zkagent/v1"` sem o prefixo
//! mágico `ARKHE:ZKAGENT:v1`, ou campos desconhecidos são rejeitados em modo *fail-closed*.

use crate::{canonical_receipt_payload_digest, judge, receipt_envelope_cbor_hex, VerifyRequest};
use arkhe_core::WorkloadIdentity;
use arkhe_flow::{AnchorCheckpoint, Receipt, Trust, Verdict, ANCHOR_CHECKPOINT_SCHEMA};
use arkhe_verify_core::mmr::{
    verify_inclusion_proof as verify_akg_mmr_v2_proof, InclusionProof as AkgMmrV2InclusionProof,
};
pub use arkhe_verify_core::zkagent::{
    ZkAgentPackage, ZKAGENT_ENVELOPE_SCHEMA, ZKAGENT_MAGIC,
};
use arkhe_verify_primitives::ReceiptEnvelope;
use serde::{Deserialize, Serialize};

/// Schema do formato de bundle JSON interno (`arkhe-zkagent-bundle/v1`, 7 chaves).
///
/// Distinto do formato wire canônico [`ZKAGENT_ENVELOPE_SCHEMA`] (`"arkhe-zkagent/v1"`,
/// prefixo `ARKHE:ZKAGENT:v1` + 6 chaves) mantido em `arkhe-verify-core::zkagent`.
pub const ZKAGENT_BUNDLE_SCHEMA: &str = "arkhe-zkagent-bundle/v1";

/// Entrada tipada resultante do despacho estrito de um arquivo `.zkagent` pelo CLI
/// `arkhe-provenance-mcp verify-zkagent`.
#[derive(Debug, Clone)]
pub enum ZkAgentInput {
    /// Envelope binário canônico `"arkhe-zkagent/v1"` (`ARKHE:ZKAGENT:v1` + 6 chaves JSON),
    /// decodificado por `arkhe_verify_core::zkagent::decode_zkagent_bytes`.
    CanonicalWire(Box<ZkAgentPackage>),
    /// Bundle JSON interno `"arkhe-zkagent-bundle/v1"` (7 chaves JSON puro).
    InternalBundle(Box<ZkAgentBundle>),
}

/// Pacote portátil de bundle interno (`arkhe-zkagent-bundle/v1`) verificado de forma
/// 100% offline pelo binário `arkhe-provenance-mcp verify-zkagent`.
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

/// Requisição offline para verificação de um [`ZkAgentPackage`] canônico
/// (`"arkhe-zkagent/v1"`, prefixo `ARKHE:ZKAGENT:v1`) contra `trust.json`,
/// propósito esperado e evidências MMR do kit de auditoria.
#[derive(Debug, Clone)]
pub struct ZkAgentWireVerifyRequest {
    pub package: ZkAgentPackage,
    pub trust: Trust,
    pub expect_purpose: Option<String>,
    /// Raiz MMR de 32 bytes em hexadecimal fixada externamente pelo auditor.
    pub expect_mmr_root: Option<String>,
    /// Prova de inclusão `AKG-MMR-v2` externa fornecida pelo kit de auditoria.
    pub external_mmr_proof: Option<AkgMmrV2InclusionProof>,
    /// Checkpoint de âncora configurado pelo auditor (`arkhe-anchor-checkpoint/v1`).
    pub anchor_checkpoint: Option<AnchorCheckpoint>,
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

fn decode_root32(raw_hex: &str, label: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(raw_hex.trim())
        .map_err(|_| format!("FAIL_CLOSED: {label} contém hexadecimal inválido"))?;
    bytes
        .try_into()
        .map_err(|_| format!("FAIL_CLOSED: {label} deve ter exatamente 32 bytes"))
}

fn checkpoint_mmr_root(checkpoint: &AnchorCheckpoint) -> Result<[u8; 32], String> {
    if checkpoint.schema != ANCHOR_CHECKPOINT_SCHEMA {
        return Err(format!(
            "FAIL_CLOSED: schema de anchor_checkpoint inválido (esperado {ANCHOR_CHECKPOINT_SCHEMA})"
        ));
    }
    let root_hex = if let Some(sc) = &checkpoint.solana_checkpoint {
        if !sc
            .root_hex
            .trim()
            .eq_ignore_ascii_case(checkpoint.root_sha256.trim())
        {
            return Err(
                "FAIL_CLOSED: solana_checkpoint.root_hex diverge de anchor_checkpoint.root_sha256"
                    .to_string(),
            );
        }
        sc.root_hex.as_str()
    } else {
        checkpoint.root_sha256.as_str()
    };
    decode_root32(root_hex, "raiz do anchor_checkpoint")
}

fn mmr_proofs_equal(a: &AkgMmrV2InclusionProof, b: &AkgMmrV2InclusionProof) -> bool {
    a.profile == b.profile
        && a.leaf_index == b.leaf_index
        && a.total_leaves == b.total_leaves
        && a.hashes == b.hashes
        && a.directions == b.directions
}

fn resolve_workload_identity(
    bundle_wi: Option<&WorkloadIdentity>,
    cli_wi: Option<&WorkloadIdentity>,
) -> Result<Option<WorkloadIdentity>, String> {
    match (bundle_wi, cli_wi) {
        (Some(a), Some(b)) if a != b => Err(
            "FAIL_CLOSED: workload_identity do pacote .zkagent diverge da fornecida na linha de comando"
                .to_string(),
        ),
        (Some(a), _) => Ok(Some(a.clone())),
        (None, Some(b)) => Ok(Some(b.clone())),
        (None, None) => Ok(None),
    }
}

/// Verifica um pacote `.zkagent` contra `trust.json` e provas `AKG-MMR-v2`
/// em modo estritamente *fail-closed* (sem banco de dados nem rede).
pub fn verify_zkagent_bundle(request: &ZkAgentVerifyRequest) -> Verdict {
    let mut extra_notes: Vec<String> = Vec::new();

    // 1. Validação de schema e identificador do pacote `.zkagent`.
    let schema_ok = if request.bundle.schema != ZKAGENT_BUNDLE_SCHEMA {
        extra_notes.push(format!(
            "FAIL_CLOSED: schema do pacote .zkagent inválido (esperado {ZKAGENT_BUNDLE_SCHEMA})"
        ));
        false
    } else if request.bundle.agent_id.trim().is_empty() {
        extra_notes.push("FAIL_CLOSED: agent_id ausente ou vazio no pacote .zkagent".to_string());
        false
    } else {
        true
    };

    // 2. Resolução e validação fail-closed da raiz MMR e da prova de inclusão AKG-MMR-v2.
    let mut mmr_ok = true;
    let bundle_root = match decode_root32(
        &request.bundle.mmr_root_hex,
        "mmr_root_hex do pacote .zkagent",
    ) {
        Ok(root) => Some(root),
        Err(err) => {
            mmr_ok = false;
            extra_notes.push(err);
            None
        }
    };

    let expected_root_from_flag = match request.expect_mmr_root.as_deref() {
        Some(raw) => match decode_root32(raw, "expect_mmr_root") {
            Ok(root) => Some(root),
            Err(err) => {
                mmr_ok = false;
                extra_notes.push(err);
                None
            }
        },
        None => None,
    };

    let expected_root_from_checkpoint = match request.anchor_checkpoint.as_ref() {
        Some(cp) => match checkpoint_mmr_root(cp) {
            Ok(root) => Some(root),
            Err(err) => {
                mmr_ok = false;
                extra_notes.push(err);
                None
            }
        },
        None => None,
    };

    if let (Some(flag_root), Some(cp_root)) =
        (expected_root_from_flag, expected_root_from_checkpoint)
    {
        if flag_root != cp_root {
            mmr_ok = false;
            extra_notes.push(
                "FAIL_CLOSED: expect_mmr_root diverge da raiz MMR de anchor_checkpoint".to_string(),
            );
        }
    }

    if let (Some(b_root), Some(flag_root)) = (bundle_root, expected_root_from_flag) {
        if b_root != flag_root {
            mmr_ok = false;
            extra_notes.push(
                "FAIL_CLOSED: raiz MMR do pacote .zkagent diverge de expect_mmr_root".to_string(),
            );
        }
    }

    if let (Some(b_root), Some(cp_root)) = (bundle_root, expected_root_from_checkpoint) {
        if b_root != cp_root {
            mmr_ok = false;
            extra_notes.push(
                "FAIL_CLOSED: raiz MMR do pacote .zkagent diverge do anchor_checkpoint".to_string(),
            );
        }
    }

    let resolved_proof: Option<&AkgMmrV2InclusionProof> = match (
        request.bundle.mmr_proof.as_ref(),
        request.external_mmr_proof.as_ref(),
    ) {
        (Some(embedded), Some(external)) => {
            if !mmr_proofs_equal(embedded, external) {
                mmr_ok = false;
                extra_notes.push(
                    "FAIL_CLOSED: prova MMR externa diverge da prova embarcada no pacote .zkagent"
                        .to_string(),
                );
            }
            Some(embedded)
        }
        (Some(embedded), None) => Some(embedded),
        (None, Some(external)) => Some(external),
        (None, None) => {
            mmr_ok = false;
            extra_notes.push(
                "FAIL_CLOSED: prova de inclusão AKG-MMR-v2 ausente no pacote .zkagent".to_string(),
            );
            None
        }
    };

    let leaf_digest = canonical_receipt_payload_digest(&request.bundle.receipt);
    if let (Some(b_root), Some(proof)) = (bundle_root, resolved_proof) {
        if !verify_akg_mmr_v2_proof(&leaf_digest, proof, &b_root) {
            mmr_ok = false;
            extra_notes.push(
                "FAIL_CLOSED: prova de inclusão AKG-MMR-v2 rejeitada contra a raiz MMR do pacote .zkagent"
                    .to_string(),
            );
        }

        if let Some(env) = request.bundle.receipt_envelope.as_ref() {
            if let Some(mmr_ref) = env.mmr_proof {
                if mmr_ref.root != b_root
                    || mmr_ref.leaf_index != proof.leaf_index
                    || mmr_ref.total_leaves != proof.total_leaves
                {
                    mmr_ok = false;
                    extra_notes.push(
                        "FAIL_CLOSED: mmr_proof do ReceiptEnvelope diverge da raiz ou metadados MMR do pacote .zkagent"
                            .to_string(),
                    );
                }
            }
        }
    }

    // 3. Reconciliação de WorkloadIdentity entre pacote e CLI.
    let (resolved_wi, wi_mismatch_note) = match resolve_workload_identity(
        request.bundle.workload_identity.as_ref(),
        request.workload_identity.as_ref(),
    ) {
        Ok(wi) => (wi, None),
        Err(note) => (None, Some(note)),
    };

    let envelope_mmr_proof = match request.bundle.receipt_envelope.as_ref() {
        Some(env) if env.mmr_proof.is_some() => resolved_proof.cloned(),
        _ => None,
    };

    // 4. Verificação canônica do recibo contra trust.json, propósito esperado e envelope PQC.
    let mut verdict = judge(&VerifyRequest {
        receipt: request.bundle.receipt.clone(),
        trust: request.trust.clone(),
        expect_purpose: request.expect_purpose.clone(),
        tenant: None,
        subject_sha256: request.subject_sha256.clone(),
        policy_sha256: request.policy_sha256.clone(),
        admission_id: request.admission_id.clone(),
        commit_id: request.commit_id.clone(),
        artifact_sha256: request.artifact_sha256.clone(),
        model_sha256: request.model_sha256.clone(),
        data_sha256: request.data_sha256.clone(),
        pipeline_sha256: request.pipeline_sha256.clone(),
        plan_sha256: request.plan_sha256.clone(),
        output_sha256: request.output_sha256.clone(),
        action_id: request.action_id.clone(),
        invariant: request.invariant.clone(),
        expect_invariant: request.expect_invariant.clone(),
        expect_invariant_version: request.expect_invariant_version.clone(),
        anchor_checkpoint: request.anchor_checkpoint.clone(),
        anchor_inclusion: None,
        receipt_envelope: request.bundle.receipt_envelope.clone(),
        receipt_envelope_mmr_proof: envelope_mmr_proof,
        workload_identity: resolved_wi,
    });

    verdict.components.insert(
        "zkagent_schema".into(),
        if schema_ok { "PASS" } else { "FAIL" }.into(),
    );
    verdict
        .components
        .insert("mmr".into(), if mmr_ok { "PASS" } else { "FAIL" }.into());

    if let Some(note) = wi_mismatch_note {
        verdict
            .components
            .insert("workload_identity".into(), "FAIL".into());
        verdict.notes.push(note);
        verdict.overall = "FAIL".into();
    }

    verdict.notes.extend(extra_notes);

    if !schema_ok || !mmr_ok || verdict.components.values().any(|status| status == "FAIL") {
        verdict.overall = "FAIL".into();
    }

    verdict
}

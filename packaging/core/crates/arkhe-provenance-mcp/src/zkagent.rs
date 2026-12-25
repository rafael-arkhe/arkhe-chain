//! Contrato Rust para verificação offline de pacotes `.zkagent` contra
//! `trust.json` e provas de inclusão `AKG-MMR-v2` do kit de auditoria.

use crate::{canonical_receipt_payload_digest, judge, receipt_envelope_cbor_hex, VerifyRequest};
use arkhe_core::WorkloadIdentity;
use arkhe_flow::{AnchorCheckpoint, Receipt, Trust, Verdict, ANCHOR_CHECKPOINT_SCHEMA};
use arkhe_verify_core::mmr::{
    verify_inclusion_proof as verify_akg_mmr_v2_proof, InclusionProof as AkgMmrV2InclusionProof,
};
use arkhe_verify_primitives::ReceiptEnvelope;
use serde::{Deserialize, Serialize};

/// Schema canônico de um pacote offline `.zkagent` do `arkhe-provenance-mcp`
/// (`arkhe-zkagent-bundle/v1`).
///
/// Distinto do envelope canônico de execução SNARK/AFiR (`arkhe-zkagent/v1`,
/// enquadrado com prefixo `ARKHE:ZKAGENT:v1`) verificado por `arkhe-verify-core`.
pub const ZKAGENT_BUNDLE_SCHEMA: &str = "arkhe-zkagent-bundle/v1";

/// Identificador do envelope canônico SNARK/AFiR verificado por `arkhe-verify-core`
/// (declarado localmente para rejeição explícita sem acoplamento entre crates).
const CANONICAL_ZKAGENT_ENVELOPE_SCHEMA: &str = "arkhe-zkagent/v1";

/// Prefixo binário mágico do envelope canônico SNARK/AFiR (`arkhe-verify-core`).
const CANONICAL_ZKAGENT_ENVELOPE_MAGIC: &[u8] = b"ARKHE:ZKAGENT:v1";

fn canonical_zkagent_v1_rejection_message() -> String {
    format!(
        "FAIL_CLOSED: wire \"{CANONICAL_ZKAGENT_ENVELOPE_SCHEMA}\" corresponde ao envelope canônico SNARK/AFiR; utilize o verificador `arkhe-verify-core` (`arkhe-provenance-mcp verify-zkagent` espera \"{ZKAGENT_BUNDLE_SCHEMA}\")"
    )
}

/// Desserializa um pacote [`ZkAgentBundle`] a partir de bytes brutos,
/// rejeitando explicitamente o formato canônico `arkhe-zkagent/v1` (tanto
/// enquadrado com prefixo `ARKHE:ZKAGENT:v1` quanto JSON de 6 chaves) e
/// direcionando o auditor ao verificador `arkhe-verify-core`.
pub fn parse_zkagent_bundle_bytes(bytes: &[u8]) -> Result<ZkAgentBundle, String> {
    if bytes.starts_with(CANONICAL_ZKAGENT_ENVELOPE_MAGIC) {
        return Err(canonical_zkagent_v1_rejection_message());
    }
    match serde_json::from_slice::<ZkAgentBundle>(bytes) {
        Ok(bundle) => Ok(bundle),
        Err(err) => {
            if let Ok(value) = serde_json::from_slice::<serde_json::Value>(bytes) {
                if value.get("schema").and_then(serde_json::Value::as_str)
                    == Some(CANONICAL_ZKAGENT_ENVELOPE_SCHEMA)
                {
                    return Err(canonical_zkagent_v1_rejection_message());
                }
            }
            Err(format!("falha ao ler pacote .zkagent: {err}"))
        }
    }
}

/// Pacote portátil `.zkagent` (`arkhe-zkagent-bundle/v1`) verificado de forma
/// 100% offline pelo binário `arkhe-provenance-mcp verify-zkagent`.
///
/// Cada pacote transporta o recibo assinado (`arkhe-receipt/v1`), a raiz MMR
/// reivindicada (`mmr_root_hex`), uma prova de inclusão `AKG-MMR-v2` opcional
/// (ou fornecida externamente pelo auditor via `--mmr-proof`), além de
/// `ReceiptEnvelope` PQC/Ed25519 e `WorkloadIdentity` opcionais.
///
/// Para envelopes canônicos `arkhe-zkagent/v1` (SNARK + AFiR v2 + `AKG-MMR-v2`),
/// utilize o verificador `arkhe-verify-core`.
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
    let schema_ok = if request.bundle.schema == CANONICAL_ZKAGENT_ENVELOPE_SCHEMA {
        extra_notes.push(canonical_zkagent_v1_rejection_message());
        false
    } else if request.bundle.schema != ZKAGENT_BUNDLE_SCHEMA {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zkagent_bundle_schema_is_disambiguated_from_canonical_v1() {
        assert_eq!(ZKAGENT_BUNDLE_SCHEMA, "arkhe-zkagent-bundle/v1");
        assert_ne!(ZKAGENT_BUNDLE_SCHEMA, CANONICAL_ZKAGENT_ENVELOPE_SCHEMA);
    }

    #[test]
    fn parse_zkagent_bundle_bytes_rejects_canonical_v1_json_and_magic_wire() {
        let canonical_json = br#"{"schema":"arkhe-zkagent/v1","version":1,"metadata":{},"io_commitments":{},"afir_mmr":{},"snark":{}}"#;
        let json_err = parse_zkagent_bundle_bytes(canonical_json)
            .expect_err("wire JSON canônico arkhe-zkagent/v1 deve ser rejeitado");
        assert!(json_err.contains("arkhe-zkagent/v1"), "erro: {json_err}");
        assert!(json_err.contains("arkhe-verify-core"), "erro: {json_err}");
        assert!(json_err.contains(ZKAGENT_BUNDLE_SCHEMA), "erro: {json_err}");

        let mut framed_wire = b"ARKHE:ZKAGENT:v1".to_vec();
        framed_wire.extend_from_slice(canonical_json);
        let framed_err = parse_zkagent_bundle_bytes(&framed_wire)
            .expect_err("wire binário ARKHE:ZKAGENT:v1 deve ser rejeitado");
        assert!(
            framed_err.contains("arkhe-zkagent/v1"),
            "erro: {framed_err}"
        );
        assert!(
            framed_err.contains("arkhe-verify-core"),
            "erro: {framed_err}"
        );
        assert!(
            framed_err.contains(ZKAGENT_BUNDLE_SCHEMA),
            "erro: {framed_err}"
        );
    }
}

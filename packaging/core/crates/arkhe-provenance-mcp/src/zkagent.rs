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
use arkhe_flow::{
    AnchorCheckpoint, Receipt, Trust, Verdict, ANCHOR_CHECKPOINT_SCHEMA, VERDICT_SCHEMA,
};
use arkhe_verify_core::afir;
use arkhe_verify_core::mmr::{
    self, verify_inclusion_proof as verify_akg_mmr_v2_proof,
    InclusionProof as AkgMmrV2InclusionProof,
};
use arkhe_verify_core::zkagent::{
    compute_afir_mmr_leaf_digest, compute_afir_receipt_id, compute_zkagent_statement_digest,
    decode_zkagent_bytes, FailClosedSnarkVerifier, SnarkProofVerifier, SnarkScheme,
};
pub use arkhe_verify_core::zkagent::{
    ZkAgentPackage, ZKAGENT_ENVELOPE_MAX_BYTES, ZKAGENT_ENVELOPE_SCHEMA, ZKAGENT_FORMAT_VERSION,
    ZKAGENT_MAGIC, ZKAGENT_MAX_PROOF_BYTES,
};
use arkhe_verify_primitives::ReceiptEnvelope;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Schema do formato de bundle JSON interno (`arkhe-zkagent-bundle/v1`, 7 chaves).
///
/// Distinto do formato wire canônico [`ZKAGENT_ENVELOPE_SCHEMA`] (`"arkhe-zkagent/v1"`,
/// prefixo `ARKHE:ZKAGENT:v1` + 6 chaves) mantido em `arkhe-verify-core::zkagent`.
pub const ZKAGENT_BUNDLE_SCHEMA: &str = "arkhe-zkagent-bundle/v1";

fn canonical_zkagent_v1_rejection_message() -> String {
    format!(
        "FAIL_CLOSED: wire \"{ZKAGENT_ENVELOPE_SCHEMA}\" corresponde ao envelope canônico SNARK/AFiR; utilize o verificador `arkhe-verify-core` (`arkhe-provenance-mcp verify-zkagent` espera \"{ZKAGENT_BUNDLE_SCHEMA}\" para bundles JSON internos ou prefixo `ARKHE:ZKAGENT:v1` para wire canônico)"
    )
}

/// Desserializa um pacote [`ZkAgentBundle`] a partir de bytes brutos,
/// rejeitando explicitamente o formato canônico `arkhe-zkagent/v1` (tanto
/// enquadrado com prefixo `ARKHE:ZKAGENT:v1` quanto JSON de 6 chaves) e
/// direcionando o auditor ao verificador `arkhe-verify-core`.
pub fn parse_zkagent_bundle_bytes(bytes: &[u8]) -> Result<ZkAgentBundle, String> {
    if bytes.starts_with(ZKAGENT_MAGIC) {
        return Err(canonical_zkagent_v1_rejection_message());
    }
    let value = arkhe_verify_core::parse_json_value_no_duplicate_keys(bytes)
        .map_err(|err| format!("FAIL_CLOSED: falha ao ler pacote .zkagent: {err}"))?;
    if value.get("schema").and_then(serde_json::Value::as_str) == Some(ZKAGENT_ENVELOPE_SCHEMA) {
        return Err(canonical_zkagent_v1_rejection_message());
    }
    serde_json::from_value::<ZkAgentBundle>(value)
        .map_err(|err| format!("falha ao ler pacote .zkagent: {err}"))
}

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
    let schema_ok = if request.bundle.schema == ZKAGENT_ENVELOPE_SCHEMA {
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

/// Constrói um [`Verdict`] *fail-closed* quando o payload `.zkagent` não pode ser
/// despachado ou decodificado em nenhum dos dois formatos aceitos.
pub fn fail_closed_parse_verdict(reason: String) -> Verdict {
    Verdict {
        schema: VERDICT_SCHEMA.to_string(),
        receipt_id: String::new(),
        kind: "zkagent".to_string(),
        overall: "FAIL".to_string(),
        components: BTreeMap::from([("zkagent_schema".to_string(), "FAIL".to_string())]),
        persistence: "NOT_PERFORMED".to_string(),
        notes: vec![reason],
    }
}

/// Valida em modo *fail-closed* que nenhuma flag exclusiva de `InternalBundle`
/// (`arkhe-zkagent-bundle/v1`) foi fornecida ao verificar um envelope wire canônico
/// (`arkhe-zkagent/v1`).
pub fn validate_canonical_wire_flags(
    supplied_flags: &[(&'static str, bool)],
) -> Result<(), String> {
    let unsupported: Vec<&'static str> = supplied_flags
        .iter()
        .filter_map(|(flag, present)| present.then_some(*flag))
        .collect();
    if unsupported.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "FAIL_CLOSED: flags exclusivas de `{ZKAGENT_BUNDLE_SCHEMA}` não são suportadas no modo wire canônico `{ZKAGENT_ENVELOPE_SCHEMA}`: {}",
            unsupported.join(", ")
        ))
    }
}

/// Despacha e decodifica um arquivo `.zkagent` sem colisão de schema:
///
/// - Bytes iniciados por [`ZKAGENT_MAGIC`] (`ARKHE:ZKAGENT:v1`) são delegados diretamente
///   a [`arkhe_verify_core::zkagent::decode_zkagent_bytes`] e exigem schema
///   [`ZKAGENT_ENVELOPE_SCHEMA`] (`"arkhe-zkagent/v1"`) e versão [`ZKAGENT_FORMAT_VERSION`].
/// - JSON puro sem prefixo mágico é despachado exclusivamente para [`ZkAgentBundle`]
///   quando declara `schema == ZKAGENT_BUNDLE_SCHEMA` (`"arkhe-zkagent-bundle/v1"`).
///
/// Payloads misturados entre os dois schemas ou envelopes `"arkhe-zkagent/v1"` sem
/// prefixo mágico são rejeitados em modo *fail-closed*.
pub fn parse_zkagent_input(bytes: &[u8]) -> Result<ZkAgentInput, String> {
    if bytes.len() > ZKAGENT_ENVELOPE_MAX_BYTES {
        return Err(format!(
            "FAIL_CLOSED: envelope `.zkagent` excede o tamanho máximo permitido ({} > {} bytes)",
            bytes.len(),
            ZKAGENT_ENVELOPE_MAX_BYTES
        ));
    }

    if bytes.starts_with(ZKAGENT_MAGIC) {
        let package = decode_zkagent_bytes(bytes).map_err(|err| err.to_string())?;
        if package.schema != ZKAGENT_ENVELOPE_SCHEMA {
            return Err(format!(
                "FAIL_CLOSED: schema do envelope `.zkagent` canônico inválido (esperado {ZKAGENT_ENVELOPE_SCHEMA}, recebido {})",
                package.schema
            ));
        }
        if package.version != ZKAGENT_FORMAT_VERSION {
            return Err(format!(
                "FAIL_CLOSED: versão do envelope `.zkagent` canônico inválida (esperado {ZKAGENT_FORMAT_VERSION}, recebido {})",
                package.version
            ));
        }
        return Ok(ZkAgentInput::CanonicalWire(Box::new(package)));
    }

    let value = arkhe_verify_core::parse_json_value_no_duplicate_keys(bytes).map_err(|err| {
        format!(
            "FAIL_CLOSED: payload `.zkagent` não inicia com prefixo mágico `ARKHE:ZKAGENT:v1` nem contém JSON válido (F0.1): {err}"
        )
    })?;

    match value.get("schema").and_then(serde_json::Value::as_str) {
        Some(ZKAGENT_BUNDLE_SCHEMA) => {
            let bundle: ZkAgentBundle = serde_json::from_value(value).map_err(|err| {
                format!(
                    "FAIL_CLOSED: bundle `{ZKAGENT_BUNDLE_SCHEMA}` inválido ou com campos incompatíveis: {err}"
                )
            })?;
            Ok(ZkAgentInput::InternalBundle(Box::new(bundle)))
        }
        Some(ZKAGENT_ENVELOPE_SCHEMA) => Err(format!(
            "FAIL_CLOSED: envelope canônico `{ZKAGENT_ENVELOPE_SCHEMA}` exige prefixo mágico binário `ARKHE:ZKAGENT:v1` (use `{ZKAGENT_BUNDLE_SCHEMA}` para bundles JSON internos)"
        )),
        Some(other) => Err(format!(
            "FAIL_CLOSED: schema `.zkagent` não suportado `{other}` (esperado `{ZKAGENT_ENVELOPE_SCHEMA}` com prefixo `ARKHE:ZKAGENT:v1` ou `{ZKAGENT_BUNDLE_SCHEMA}`)"
        )),
        None => Err(format!(
            "FAIL_CLOSED: campo `schema` ausente ou inválido no payload `.zkagent` (esperado `{ZKAGENT_ENVELOPE_SCHEMA}` com prefixo `ARKHE:ZKAGENT:v1` ou `{ZKAGENT_BUNDLE_SCHEMA}`)"
        )),
    }
}

fn is_zero_digest(digest: &[u8; 32]) -> bool {
    digest.iter().all(|&b| b == 0)
}

/// Verifica um envelope wire canônico [`ZkAgentPackage`] (`"arkhe-zkagent/v1"`)
/// decodificado por `arkhe-verify-core::zkagent` contra `trust.json`, propósito esperado
/// e evidências `AKG-MMR-v2`, em modo estritamente *fail-closed*.
pub fn verify_zkagent_wire_package(request: &ZkAgentWireVerifyRequest) -> Verdict {
    let pkg = &request.package;
    let mut notes: Vec<String> = Vec::new();
    let mut components: BTreeMap<String, String> = BTreeMap::new();

    // 1. Schema e versão do envelope canônico.
    let schema_ok = if pkg.schema != ZKAGENT_ENVELOPE_SCHEMA {
        notes.push(format!(
            "FAIL_CLOSED: schema do envelope `.zkagent` inválido (esperado {ZKAGENT_ENVELOPE_SCHEMA}, recebido {})",
            pkg.schema
        ));
        false
    } else if pkg.version != ZKAGENT_FORMAT_VERSION {
        notes.push(format!(
            "FAIL_CLOSED: versão do envelope `.zkagent` inválida (esperado {ZKAGENT_FORMAT_VERSION}, recebido {})",
            pkg.version
        ));
        false
    } else {
        true
    };
    components.insert(
        "zkagent_schema".into(),
        if schema_ok { "PASS" } else { "FAIL" }.into(),
    );

    // 2. Propósito do catálogo `trust.json`.
    let purpose_ok = match request.expect_purpose.as_deref() {
        Some(expected) if request.trust.purpose != expected => {
            notes.push(format!(
                "FAIL_CLOSED: propósito de trust.json (`{}`) diverge de expect_purpose (`{expected}`)",
                request.trust.purpose
            ));
            false
        }
        _ => true,
    };
    components.insert(
        "purpose".into(),
        if purpose_ok { "PASS" } else { "FAIL" }.into(),
    );

    // 3. Integridade estrutural e vínculo do statement SNARK (`public_inputs_digest`).
    let mut statement_ok = true;
    if pkg.metadata.agent_id.trim().is_empty()
        || pkg.metadata.session_id.trim().is_empty()
        || pkg.metadata.model_weights_cid.trim().is_empty()
        || pkg.metadata.executed_at_unix_secs == 0
        || is_zero_digest(&pkg.metadata.policy_digest)
        || is_zero_digest(&pkg.metadata.trace_digest)
        || is_zero_digest(&pkg.io_commitments.input_digest)
        || is_zero_digest(&pkg.io_commitments.output_digest)
        || is_zero_digest(&pkg.io_commitments.state_before_digest)
        || is_zero_digest(&pkg.io_commitments.state_after_digest)
        || is_zero_digest(&pkg.afir_mmr.afir_receipt.inference_root)
        || is_zero_digest(&pkg.afir_mmr.receipt_id)
        || is_zero_digest(&pkg.afir_mmr.mmr_root)
        || is_zero_digest(&pkg.afir_mmr.mmr_leaf_hash)
        || pkg.snark.verifying_key_id.trim().is_empty()
        || is_zero_digest(&pkg.snark.verifying_key_digest)
        || is_zero_digest(&pkg.snark.public_inputs_digest)
        || pkg.snark.proof_bytes.is_empty()
        || pkg.snark.proof_bytes.len() > ZKAGENT_MAX_PROOF_BYTES
    {
        statement_ok = false;
        notes.push(
            "FAIL_CLOSED: campos obrigatórios vazios, zerados ou fora do limite no envelope `.zkagent`"
                .to_string(),
        );
    }

    if pkg.metadata.session_id != pkg.afir_mmr.afir_receipt.session_id
        || pkg.metadata.sequence_number != pkg.afir_mmr.afir_receipt.sequence_number
        || pkg.metadata.model_weights_cid != pkg.afir_mmr.afir_receipt.model_weights_cid
        || pkg.metadata.executed_at_unix_secs != pkg.afir_mmr.afir_receipt.timestamp
        || pkg.io_commitments.input_digest != pkg.afir_mmr.afir_receipt.input_digest
        || pkg.io_commitments.output_digest != pkg.afir_mmr.afir_receipt.output_digest
    {
        statement_ok = false;
        notes.push(
            "FAIL_CLOSED: metadados ou compromissos IO do envelope `.zkagent` divergem do recibo AFiR v2"
                .to_string(),
        );
    }

    let parsed_scheme = match SnarkScheme::parse(&pkg.snark.scheme) {
        Ok(scheme) => Some(scheme),
        Err(err) => {
            statement_ok = false;
            notes.push(err.to_string());
            None
        }
    };

    if let Some(scheme) = parsed_scheme {
        let expected_public_inputs = compute_zkagent_statement_digest(
            &pkg.metadata,
            &pkg.io_commitments,
            &pkg.afir_mmr.receipt_id,
            &pkg.afir_mmr.mmr_root,
            &pkg.afir_mmr.afir_receipt.inference_root,
            scheme,
            &pkg.snark.verifying_key_id,
            &pkg.snark.verifying_key_digest,
        );
        if pkg.snark.public_inputs_digest != expected_public_inputs {
            statement_ok = false;
            notes.push(
                "FAIL_CLOSED: `public_inputs_digest` diverge da declaração canônica vinculada ao recibo AFiR/MMR"
                    .to_string(),
            );
        }
    }
    components.insert(
        "zkagent_statement".into(),
        if statement_ok { "PASS" } else { "FAIL" }.into(),
    );

    // 4. Verificação criptográfica do recibo AFiR v2 (ML-DSA-65) e `receipt_id`.
    let trusted_key_bytes: Vec<Vec<u8>> = request
        .trust
        .keys
        .values()
        .filter_map(|raw_hex| hex::decode(raw_hex.trim()).ok())
        .collect();
    let trusted_key_slices: Vec<&[u8]> = trusted_key_bytes.iter().map(Vec::as_slice).collect();
    let mut afir_ok = true;
    if trusted_key_slices.is_empty() {
        afir_ok = false;
        notes.push(
            "FAIL_CLOSED: trust.json não contém chaves públicas válidas para verificação AFiR v2"
                .to_string(),
        );
    } else if let Err(err) = afir::verify(&pkg.afir_mmr.afir_receipt, &trusted_key_slices) {
        afir_ok = false;
        notes.push(format!(
            "FAIL_CLOSED: falha na verificação do recibo AFiR v2: {err}"
        ));
    }
    match compute_afir_receipt_id(&pkg.afir_mmr.afir_receipt) {
        Ok(expected_id) if expected_id == pkg.afir_mmr.receipt_id => {}
        Ok(_) => {
            afir_ok = false;
            notes.push(
                "FAIL_CLOSED: `receipt_id` do pacote `.zkagent` diverge do identificador canônico do recibo AFiR v2"
                    .to_string(),
            );
        }
        Err(err) => {
            afir_ok = false;
            notes.push(err.to_string());
        }
    }
    components.insert(
        "afir_signature".into(),
        if afir_ok { "PASS" } else { "FAIL" }.into(),
    );

    // 5. Verificação de inclusão `AKG-MMR-v2` e conciliação com flags/checkpoint do auditor.
    let mut mmr_ok = true;
    let expected_root_from_flag = match request.expect_mmr_root.as_deref() {
        Some(raw) => match decode_root32(raw, "expect_mmr_root") {
            Ok(root) => Some(root),
            Err(err) => {
                mmr_ok = false;
                notes.push(err);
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
                notes.push(err);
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
            notes.push(
                "FAIL_CLOSED: expect_mmr_root diverge da raiz MMR de anchor_checkpoint".to_string(),
            );
        }
    }
    if let Some(flag_root) = expected_root_from_flag {
        if pkg.afir_mmr.mmr_root != flag_root {
            mmr_ok = false;
            notes.push(
                "FAIL_CLOSED: raiz MMR do envelope `.zkagent` diverge de expect_mmr_root"
                    .to_string(),
            );
        }
    }
    if let Some(cp_root) = expected_root_from_checkpoint {
        if pkg.afir_mmr.mmr_root != cp_root {
            mmr_ok = false;
            notes.push(
                "FAIL_CLOSED: raiz MMR do envelope `.zkagent` diverge do anchor_checkpoint"
                    .to_string(),
            );
        }
    }
    if let Some(external) = request.external_mmr_proof.as_ref() {
        if !mmr_proofs_equal(&pkg.afir_mmr.mmr_inclusion_proof, external) {
            mmr_ok = false;
            notes.push(
                "FAIL_CLOSED: prova MMR externa diverge da prova embarcada no envelope `.zkagent`"
                    .to_string(),
            );
        }
    }

    let leaf_digest =
        compute_afir_mmr_leaf_digest(&pkg.afir_mmr.receipt_id, &pkg.afir_mmr.afir_receipt);
    let expected_leaf_hash = mmr::leaf_hash(&leaf_digest);
    if pkg.afir_mmr.mmr_leaf_hash != expected_leaf_hash {
        mmr_ok = false;
        notes.push(
            "FAIL_CLOSED: `mmr_leaf_hash` diverge do hash canônico da folha AFiR no `AKG-MMR-v2`"
                .to_string(),
        );
    }
    if let Err(err) = mmr::verify_inclusion_proof_checked(
        &leaf_digest,
        &pkg.afir_mmr.mmr_inclusion_proof,
        &pkg.afir_mmr.mmr_root,
    ) {
        mmr_ok = false;
        notes.push(format!(
            "FAIL_CLOSED: prova de inclusão `AKG-MMR-v2` inválida: {err}"
        ));
    }
    components.insert("mmr".into(), if mmr_ok { "PASS" } else { "FAIL" }.into());

    // 6. Verificação SNARK estritamente fail-closed (rejeita sem backend criptográfico real).
    let snark_ok = match parsed_scheme {
        Some(scheme) => match FailClosedSnarkVerifier.verify_snark_proof(
            scheme,
            &pkg.snark.verifying_key_id,
            &pkg.snark.verifying_key_digest,
            &pkg.snark.public_inputs_digest,
            &pkg.snark.proof_bytes,
        ) {
            Ok(()) => true,
            Err(err) => {
                notes.push(err.to_string());
                false
            }
        },
        None => false,
    };
    components.insert(
        "snark".into(),
        if snark_ok { "PASS" } else { "FAIL" }.into(),
    );

    let overall = if components.values().any(|status| status == "FAIL") {
        "FAIL"
    } else {
        "PASS"
    };

    Verdict {
        schema: VERDICT_SCHEMA.to_string(),
        receipt_id: hex::encode(pkg.afir_mmr.receipt_id),
        kind: "zkagent-wire".to_string(),
        overall: overall.to_string(),
        components,
        persistence: "NOT_PERFORMED".to_string(),
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zkagent_bundle_schema_is_disambiguated_from_canonical_v1() {
        assert_eq!(ZKAGENT_BUNDLE_SCHEMA, "arkhe-zkagent-bundle/v1");
        assert_ne!(ZKAGENT_BUNDLE_SCHEMA, ZKAGENT_ENVELOPE_SCHEMA);
    }

    #[test]
    fn parse_zkagent_bundle_bytes_rejects_canonical_v1_json_and_magic_wire() {
        let canonical_json = br#"{"schema":"arkhe-zkagent/v1","version":1,"metadata":{},"io_commitments":{},"afir_mmr":{},"snark":{}}"#;
        let json_err = parse_zkagent_bundle_bytes(canonical_json)
            .expect_err("wire JSON canônico arkhe-zkagent/v1 deve ser rejeitado");
        assert!(json_err.contains("arkhe-zkagent/v1"), "erro: {json_err}");
        assert!(json_err.contains("arkhe-verify-core"), "erro: {json_err}");
        assert!(json_err.contains(ZKAGENT_BUNDLE_SCHEMA), "erro: {json_err}");

        let mut framed_wire = ZKAGENT_MAGIC.to_vec();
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

    #[test]
    fn zkagent_parsers_reject_duplicate_json_keys_fail_closed() {
        // Duplicação de chave dentro de `receipt.body` (Value) seria aceita silenciosamente por `serde_json::from_slice`.
        let dup_bundle = format!(
            r#"{{
                "schema": "{ZKAGENT_BUNDLE_SCHEMA}",
                "agent_id": "agent-f01",
                "receipt": {{
                    "schema": "arkhe-receipt/v1",
                    "id": "a29d516e73a9d40d8fe35540bfd181eaf4101ecafe90fd1b35cf2a324ca74691",
                    "body": {{
                        "issuer": "flow",
                        "kind": "admission",
                        "operation": "record",
                        "policy_sha256": "4b56a24ba1471939c97bff97d4e036a15ac73c56d0bda7d5b608f3eb2e97aee2",
                        "subject_sha256": "f503f19340ddda94272e202aa204fff3898a605c6633b32916ae17adddda3c09",
                        "tenant": "attacker",
                        "tenant": "gate0"
                    }},
                    "signer": "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c",
                    "signature": "e0121438b3c923a632b4fa12fffd4165f83e58c83bf8e8627244814111aee6f223134abdbced7f8ea0bcf3534dad7efb9bb2684682c02169349d633d634db903"
                }},
                "mmr_root_hex": "{}"
            }}"#,
            "ab".repeat(32)
        );

        let bundle_err = parse_zkagent_bundle_bytes(dup_bundle.as_bytes()).expect_err(
            "parse_zkagent_bundle_bytes deve rejeitar chave JSON duplicada em receipt.body (F0.1)",
        );
        assert!(
            bundle_err.contains("duplicate"),
            "erro esperado mencionando duplicate em parse_zkagent_bundle_bytes: {bundle_err}"
        );

        let input_err = parse_zkagent_input(dup_bundle.as_bytes()).expect_err(
            "parse_zkagent_input deve rejeitar chave JSON duplicada em receipt.body (F0.1)",
        );
        assert!(
            input_err.contains("duplicate"),
            "erro esperado mencionando duplicate em parse_zkagent_input: {input_err}"
        );
    }

    #[test]
    fn zkagent_parse_rejects_duplicate_keys() {
        let dup_schema_json =
            br#"{"schema":"arkhe-zkagent-bundle/v1","schema":"arkhe-zkagent/v1"}"#;

        let bundle_err = parse_zkagent_bundle_bytes(dup_schema_json)
            .expect_err("parse_zkagent_bundle_bytes deve rejeitar chave `schema` duplicada (F0.1)");
        assert!(
            bundle_err.contains("duplicate JSON object key"),
            "parse_zkagent_bundle_bytes deve falhar por chave duplicada F0.1, recebido: {bundle_err}"
        );

        let input_err = parse_zkagent_input(dup_schema_json)
            .expect_err("parse_zkagent_input deve rejeitar chave `schema` duplicada (F0.1)");
        assert!(
            input_err.contains("duplicate JSON object key"),
            "parse_zkagent_input deve falhar por chave duplicada F0.1, recebido: {input_err}"
        );
    }
}

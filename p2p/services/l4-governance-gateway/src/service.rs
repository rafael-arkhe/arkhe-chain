use crate::journal_actor::{
    JournalActorError, RecordGatewayEventRequest, RecordSlhDsaEmergencyRotationRequest,
    ReplayJournalActor, ReplayJournalHandle, DEFAULT_JOURNAL_BACKPRESSURE_TIMEOUT,
    DEFAULT_JOURNAL_CHANNEL_CAPACITY,
};
use crate::keystore::GatewayKeyProvider;
use crate::replay_store::{PersistentReplayStore, ReplayError};
use arkhe_ann_spec::{
    compute_bundle_header_digest, verify_rsi_evidence_bundle_with_policy, RsiEvidenceBundle,
    RsiEvidenceError, RsiVerificationPolicy,
};
use arkhe_core::Digest32;
use arkhe_crypto::{
    CryptoError, GatewayTrustRoot, RsiAdmissionCertificate, SLH_DSA_128S_PUBLIC_KEY_LEN,
    SLH_DSA_128S_SIGNATURE_LEN,
};
use arkhe_governance_journal::{
    verify_slh_dsa_contingency_envelope, SlhDsaContingencyEntry, SlhDsaContingencyTrustPolicy,
    SlhDsaEmergencyRotationParams,
};
use arkhe_openclaw::{ProposalScope, SelfImprovementProposal};
use k256::schnorr::{
    signature::hazmat::{PrehashSigner, PrehashVerifier},
    Signature, SigningKey, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::sync::Semaphore;

pub const GATEWAY_CHAIN_ID: &str = "l4-governance-gateway";

#[derive(Error, Debug)]
pub enum GatewayError {
    #[error("falha na verificação da evidência RSI: {0}")]
    Evidence(#[from] RsiEvidenceError),
    #[error("bloqueio de repetição no gateway: {0}")]
    Replay(#[from] ReplayError),
    #[error("falha criptográfica ao emitir certificado de admissão: {0}")]
    Crypto(#[from] CryptoError),
    #[error("requisição inválida: {0}")]
    InvalidRequest(String),
    #[error("erro interno de sincronização do gateway")]
    LockPoisoned,
    #[error("diário de repetição sobrecarregado: {0}")]
    JournalOverloaded(String),
    #[error("ator do diário de repetição indisponível: {0}")]
    JournalUnavailable(String),
    #[error("falha interna em tarefa bloqueante do gateway: {0}")]
    TaskJoin(String),
}

pub const WEIGHT_MANIFEST_DOMAIN: &str = "ARKHE:L4_GATEWAY:WEIGHT_ARTIFACT_MANIFEST:v1";

const STANDARD_ALLOWED_LAYERS: &[&str] = &[
    "runtime_heuristic",
    "runtime_heuristics",
    "cache_tuning",
    "scheduler_hint",
    "telemetry_sampling",
];

const CONSTITUTIONAL_KEYWORDS: &[&str] = &[
    "constitution",
    "governance",
    "policy",
    "quorum",
    "validator_set",
    "trust_root",
    "invariant",
];

/// Manifesto estruturado do artefato de pesos/parâmetros inspecionado pelo L4 Governance Gateway
/// para derivar deterministicamente o `ProposalScope` sem confiar em declarações do chamador.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WeightArtifactManifest {
    pub weights_cid: String,
    pub target_layers: Vec<String>,
    #[serde(default)]
    pub modifies_protected_weights: bool,
    #[serde(default)]
    pub modifies_constitution: bool,
    #[serde(default)]
    pub parameter_delta_count: u64,
    #[serde(default)]
    pub artifact_payload_digest: Option<String>,
    #[serde(default)]
    pub nostr_event_id: Option<String>,
    #[serde(default)]
    pub publisher_signature: Option<String>,
}

impl WeightArtifactManifest {
    /// Deriva deterministicamente o [`ProposalScope`] a partir do conteúdo do manifesto
    /// em modo fail-closed.
    pub fn derive_scope(&self) -> ProposalScope {
        if self.modifies_constitution {
            return ProposalScope::ConstitutionalAmendment;
        }
        for layer in &self.target_layers {
            let normalized = layer.trim().to_ascii_lowercase();
            if CONSTITUTIONAL_KEYWORDS
                .iter()
                .any(|kw| normalized.contains(kw))
            {
                return ProposalScope::ConstitutionalAmendment;
            }
        }
        if self.modifies_protected_weights
            || self.parameter_delta_count > 0
            || self.target_layers.is_empty()
        {
            return ProposalScope::ProtectedWeights;
        }
        let all_standard = self.target_layers.iter().all(|layer| {
            let normalized = layer.trim().to_ascii_lowercase();
            STANDARD_ALLOWED_LAYERS.contains(&normalized.as_str())
        });
        if all_standard {
            ProposalScope::Standard
        } else {
            ProposalScope::ProtectedWeights
        }
    }

    /// Calcula o resumo CBOR canônico com separação de domínio do manifesto normalizado.
    pub fn canonical_digest(&self) -> Result<Digest32, GatewayError> {
        let mut sorted_layers: Vec<String> = self
            .target_layers
            .iter()
            .map(|l| l.trim().to_ascii_lowercase())
            .collect();
        sorted_layers.sort();
        sorted_layers.dedup();

        #[derive(Serialize)]
        struct CanonicalManifestPayload<'a> {
            weights_cid: &'a str,
            target_layers: &'a [String],
            modifies_protected_weights: bool,
            modifies_constitution: bool,
            parameter_delta_count: u64,
            artifact_payload_digest: Option<&'a str>,
            nostr_event_id: Option<&'a str>,
        }

        let payload = CanonicalManifestPayload {
            weights_cid: self.weights_cid.trim(),
            target_layers: &sorted_layers,
            modifies_protected_weights: self.modifies_protected_weights,
            modifies_constitution: self.modifies_constitution,
            parameter_delta_count: self.parameter_delta_count,
            artifact_payload_digest: self.artifact_payload_digest.as_deref(),
            nostr_event_id: self.nostr_event_id.as_deref(),
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .map_err(|e| GatewayError::InvalidRequest(format!("erro CBOR do manifesto: {e}")))?;
        Ok(arkhe_core::hash_domain(WEIGHT_MANIFEST_DOMAIN, &encoded))
    }

    /// Assina o resumo canônico do manifesto com BIP-340 Schnorr e preenche `publisher_signature`.
    pub fn sign_bip340(&mut self, privkey_bytes: &[u8; 32]) -> Result<String, GatewayError> {
        let digest = self.canonical_digest()?;
        let signing_key = SigningKey::from_bytes(privkey_bytes.into()).map_err(|err| {
            GatewayError::Evidence(RsiEvidenceError::UnsignedOrUnboundTelemetry(format!(
                "manifest_signing_key_invalid: {err}"
            )))
        })?;
        let signature: Signature = signing_key.sign_prehash(digest.as_bytes()).map_err(|err| {
            GatewayError::Evidence(RsiEvidenceError::UnsignedOrUnboundTelemetry(format!(
                "manifest_signing_failed: {err}"
            )))
        })?;
        let sig_hex = hex::encode(signature.to_bytes());
        self.publisher_signature = Some(sig_hex.clone());
        Ok(sig_hex)
    }

    /// Verifica a assinatura BIP-340 do publicador e o vínculo exato do manifesto ao bundle RSI.
    pub fn verify_authenticated(
        &self,
        expected_weights_cid: &str,
        expected_delta_bundle_digest: &Digest32,
        expected_nostr_event_id: &str,
        expected_publisher_pubkey: &str,
        min_parameter_delta_count: u64,
    ) -> Result<Digest32, GatewayError> {
        let weights_cid = self.weights_cid.trim();
        let expected_cid = expected_weights_cid.trim();
        if weights_cid.is_empty() || weights_cid != expected_cid {
            return Err(GatewayError::Evidence(
                RsiEvidenceError::UnsignedOrUnboundTelemetry(
                    "manifest_weights_cid_mismatch".to_string(),
                ),
            ));
        }

        let expected_digest_hex = expected_delta_bundle_digest.to_hex();
        let Some(payload_digest) = self.artifact_payload_digest.as_deref() else {
            return Err(GatewayError::Evidence(
                RsiEvidenceError::UnsignedOrUnboundTelemetry(
                    "manifest_payload_digest_missing".to_string(),
                ),
            ));
        };
        if !is_lowercase_hex(payload_digest, 64) || payload_digest != expected_digest_hex {
            return Err(GatewayError::Evidence(
                RsiEvidenceError::UnsignedOrUnboundTelemetry(
                    "manifest_payload_digest_mismatch".to_string(),
                ),
            ));
        }

        let Some(event_id) = self.nostr_event_id.as_deref() else {
            return Err(GatewayError::Evidence(
                RsiEvidenceError::UnsignedOrUnboundTelemetry(
                    "manifest_nostr_event_id_missing".to_string(),
                ),
            ));
        };
        if !is_lowercase_hex(event_id, 64) || event_id != expected_nostr_event_id {
            return Err(GatewayError::Evidence(
                RsiEvidenceError::UnsignedOrUnboundTelemetry(
                    "manifest_nostr_event_id_mismatch".to_string(),
                ),
            ));
        }

        if self.parameter_delta_count < min_parameter_delta_count {
            return Err(GatewayError::Evidence(
                RsiEvidenceError::UnsignedOrUnboundTelemetry(
                    "manifest_parameter_delta_count_below_steps".to_string(),
                ),
            ));
        }

        if !is_lowercase_hex(expected_publisher_pubkey, 64) {
            return Err(GatewayError::Evidence(
                RsiEvidenceError::UnsignedOrUnboundTelemetry(
                    "manifest_publisher_pubkey_invalid".to_string(),
                ),
            ));
        }
        let pk_bytes = hex::decode(expected_publisher_pubkey).map_err(|_| {
            GatewayError::Evidence(RsiEvidenceError::UnsignedOrUnboundTelemetry(
                "manifest_publisher_pubkey_invalid".to_string(),
            ))
        })?;
        let pk_arr: [u8; 32] = pk_bytes.try_into().map_err(|_| {
            GatewayError::Evidence(RsiEvidenceError::UnsignedOrUnboundTelemetry(
                "manifest_publisher_pubkey_invalid".to_string(),
            ))
        })?;
        let verifying_key = VerifyingKey::from_bytes((&pk_arr).into()).map_err(|_| {
            GatewayError::Evidence(RsiEvidenceError::UnsignedOrUnboundTelemetry(
                "manifest_publisher_pubkey_invalid".to_string(),
            ))
        })?;

        let Some(sig_hex) = self.publisher_signature.as_deref() else {
            return Err(GatewayError::Evidence(
                RsiEvidenceError::UnsignedOrUnboundTelemetry(
                    "manifest_publisher_signature_missing".to_string(),
                ),
            ));
        };
        if !is_lowercase_hex(sig_hex, 128) {
            return Err(GatewayError::Evidence(
                RsiEvidenceError::UnsignedOrUnboundTelemetry(
                    "manifest_publisher_signature_invalid".to_string(),
                ),
            ));
        }
        let sig_bytes = hex::decode(sig_hex).map_err(|_| {
            GatewayError::Evidence(RsiEvidenceError::UnsignedOrUnboundTelemetry(
                "manifest_publisher_signature_invalid".to_string(),
            ))
        })?;
        let signature = Signature::try_from(sig_bytes.as_slice()).map_err(|_| {
            GatewayError::Evidence(RsiEvidenceError::UnsignedOrUnboundTelemetry(
                "manifest_publisher_signature_invalid".to_string(),
            ))
        })?;

        let digest = self.canonical_digest()?;
        verifying_key
            .verify_prehash(digest.as_bytes(), &signature)
            .map_err(|_| {
                GatewayError::Evidence(RsiEvidenceError::UnsignedOrUnboundTelemetry(
                    "manifest_publisher_signature_verification_failed".to_string(),
                ))
            })?;

        Ok(digest)
    }
}

fn is_lowercase_hex(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngestRsiRequest {
    pub bundle: RsiEvidenceBundle,
    pub proposer_id: String,
    pub description: String,
    pub new_weights_cid: String,
    /// Campo legado ignorado pelo gateway: o escopo é derivado exclusivamente do manifesto.
    #[serde(default)]
    pub scope: ProposalScope,
    /// Manifesto do artefato inspecionado pelo gateway para derivação determinística do escopo.
    #[serde(default)]
    pub artifact_manifest: Option<WeightArtifactManifest>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IngestRsiResponse {
    pub proposal: SelfImprovementProposal,
    pub certificate: RsiAdmissionCertificate,
    pub certified_scope: ProposalScope,
    pub manifest_digest: String,
    pub final_accumulator_hash: String,
    pub delta_bundle_digest: String,
    pub bundle_header_digest: String,
    pub nostr_event_id: String,
}

/// Requisição autenticada para verificação FIPS 205 e registro anti-replay de envelope de
/// contingência `SLH-DSA-SHA2-128s` (Fase 1 de I-WG-06).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlhDsaContingencyRequest {
    pub chain_id: String,
    pub rotation_epoch: u64,
    /// Payload bruto assinado codificado em hexadecimal.
    pub payload_hex: String,
    /// Chave pública SLH-DSA-SHA2-128s codificada em hexadecimal.
    pub public_key_hex: String,
    /// Assinatura SLH-DSA-SHA2-128s codificada em hexadecimal.
    pub signature_hex: String,
    /// Contexto FIPS 205 não vazio (1..=255 bytes UTF-8).
    pub fips205_context: String,
    /// Compromisso de 32 bytes da raiz de quórum SLH-DSA em hexadecimal (64 caracteres).
    pub quorum_root_commitment_hex: String,
    /// Opcional: hash do novo conjunto de validadores para também registrar na tabela
    /// `slh_dsa_emergency_rotations` após validação do envelope.
    #[serde(default)]
    pub new_validator_set_hash: Option<String>,
    /// Opcional: emissor constitucional registrado junto à rotação emergencial.
    #[serde(default)]
    pub issuer: Option<String>,
}

/// Resposta da verificação FIPS 205 e persistência WAL de contingência SLH-DSA-SHA2-128s.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlhDsaContingencyResponse {
    pub entry: SlhDsaContingencyEntry,
    pub emergency_rotation_recorded: bool,
}

/// Comprimento máximo permitido em caracteres hexadecimais para `payload_hex` em requisições
/// de contingência `SLH-DSA-SHA2-128s` (2 KiB brutos = 4096 caracteres hexadecimais).
pub const MAX_SLH_DSA_PAYLOAD_HEX_LEN: usize = 4_096;

const SLH_DSA_PUBLIC_KEY_HEX_LEN: usize = SLH_DSA_128S_PUBLIC_KEY_LEN * 2;
const SLH_DSA_SIGNATURE_HEX_LEN: usize = SLH_DSA_128S_SIGNATURE_LEN * 2;
const QUORUM_ROOT_COMMITMENT_HEX_LEN: usize = 32 * 2;

struct ParsedSlhDsaContingencyRequest {
    chain_id: String,
    rotation_epoch: u64,
    payload: Vec<u8>,
    public_key: Vec<u8>,
    signature: Vec<u8>,
    fips205_context: Vec<u8>,
    quorum_root_commitment: [u8; 32],
    recorded_at: u64,
    emergency_rotation: Option<SlhDsaEmergencyRotationParams>,
}

fn parse_slh_dsa_contingency_request(
    req: SlhDsaContingencyRequest,
    default_issuer: &str,
) -> Result<ParsedSlhDsaContingencyRequest, GatewayError> {
    if req.chain_id.trim().is_empty() {
        return Err(GatewayError::InvalidRequest(
            "chain_id é obrigatório".to_string(),
        ));
    }
    if req.rotation_epoch == 0 {
        return Err(GatewayError::InvalidRequest(
            "rotation_epoch deve ser > 0".to_string(),
        ));
    }
    if req.fips205_context.trim().is_empty() || req.fips205_context.len() > 255 {
        return Err(GatewayError::InvalidRequest(
            "fips205_context deve ser não vazio e ter no máximo 255 bytes".to_string(),
        ));
    }

    let payload_hex = req.payload_hex.trim();
    if payload_hex.is_empty()
        || payload_hex.len() > MAX_SLH_DSA_PAYLOAD_HEX_LEN
        || !payload_hex.len().is_multiple_of(2)
    {
        return Err(GatewayError::InvalidRequest(format!(
            "payload_hex deve ser hexadecimal par não vazio com no máximo {MAX_SLH_DSA_PAYLOAD_HEX_LEN} caracteres"
        )));
    }
    let public_key_hex = req.public_key_hex.trim();
    if public_key_hex.len() != SLH_DSA_PUBLIC_KEY_HEX_LEN {
        return Err(GatewayError::InvalidRequest(format!(
            "public_key_hex deve conter exatamente {SLH_DSA_PUBLIC_KEY_HEX_LEN} caracteres hexadecimais ({SLH_DSA_128S_PUBLIC_KEY_LEN} bytes)"
        )));
    }
    let signature_hex = req.signature_hex.trim();
    if signature_hex.len() != SLH_DSA_SIGNATURE_HEX_LEN {
        return Err(GatewayError::InvalidRequest(format!(
            "signature_hex deve conter exatamente {SLH_DSA_SIGNATURE_HEX_LEN} caracteres hexadecimais ({SLH_DSA_128S_SIGNATURE_LEN} bytes)"
        )));
    }
    let quorum_root_hex = req.quorum_root_commitment_hex.trim();
    if quorum_root_hex.len() != QUORUM_ROOT_COMMITMENT_HEX_LEN {
        return Err(GatewayError::InvalidRequest(format!(
            "quorum_root_commitment_hex deve conter exatamente {QUORUM_ROOT_COMMITMENT_HEX_LEN} caracteres hexadecimais (32 bytes)"
        )));
    }

    let payload = hex::decode(payload_hex)
        .map_err(|e| GatewayError::InvalidRequest(format!("payload_hex inválido: {e}")))?;
    let public_key = hex::decode(public_key_hex)
        .map_err(|e| GatewayError::InvalidRequest(format!("public_key_hex inválido: {e}")))?;
    let signature = hex::decode(signature_hex)
        .map_err(|e| GatewayError::InvalidRequest(format!("signature_hex inválido: {e}")))?;
    let commitment_bytes = hex::decode(quorum_root_hex).map_err(|e| {
        GatewayError::InvalidRequest(format!("quorum_root_commitment_hex inválido: {e}"))
    })?;
    let quorum_root_commitment: [u8; 32] = commitment_bytes.try_into().map_err(|_| {
        GatewayError::InvalidRequest(
            "quorum_root_commitment_hex deve conter exatamente 32 bytes".to_string(),
        )
    })?;
    if quorum_root_commitment == [0u8; 32] {
        return Err(GatewayError::InvalidRequest(
            "quorum_root_commitment_hex não pode ser nulo".to_string(),
        ));
    }

    let emergency_rotation = if let Some(valset_hash) = req.new_validator_set_hash {
        let trimmed = valset_hash.trim().to_string();
        if trimmed.is_empty() {
            return Err(GatewayError::InvalidRequest(
                "new_validator_set_hash não pode ser vazio quando informado".to_string(),
            ));
        }
        let issuer = req
            .issuer
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default_issuer)
            .to_string();
        Some(SlhDsaEmergencyRotationParams {
            new_validator_set_hash: trimmed,
            issuer,
        })
    } else {
        None
    };

    let recorded_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    Ok(ParsedSlhDsaContingencyRequest {
        chain_id: req.chain_id,
        rotation_epoch: req.rotation_epoch,
        payload,
        public_key,
        signature,
        fips205_context: req.fips205_context.into_bytes(),
        quorum_root_commitment,
        recorded_at,
        emergency_rotation,
    })
}

struct VerifiedIngestStage {
    proposal: SelfImprovementProposal,
    final_accumulator_hash: Digest32,
    delta_bundle_digest: Digest32,
    bundle_header_digest: Digest32,
    nostr_event_id: Digest32,
    derived_scope: ProposalScope,
    manifest_digest: Digest32,
    issued_at: u64,
    event_id_hex: String,
    final_acc_hex: String,
    journal_request: RecordGatewayEventRequest,
}

fn default_cpu_concurrency() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get().saturating_mul(2))
        .unwrap_or(8)
        .clamp(4, 64)
}

fn map_journal_error(err: JournalActorError) -> GatewayError {
    match err {
        JournalActorError::Replay(replay_err) => GatewayError::Replay(replay_err),
        JournalActorError::QueueFull => GatewayError::JournalOverloaded(err.to_string()),
        JournalActorError::ActorUnavailable => GatewayError::JournalUnavailable(err.to_string()),
    }
}

fn verify_and_build_proposal(
    policy: &RsiVerificationPolicy,
    req: IngestRsiRequest,
) -> Result<VerifiedIngestStage, GatewayError> {
    if req.proposer_id.trim().is_empty() || req.new_weights_cid.trim().is_empty() {
        return Err(GatewayError::InvalidRequest(
            "proposer_id e new_weights_cid são obrigatórios".to_string(),
        ));
    }

    // 1. Verificação completa v2 NIP-01 BIP-340 + WindingAccumulator + ConvergenceBounds + metadados
    let acc = verify_rsi_evidence_bundle_with_policy(
        &req.bundle,
        policy.policy_ceiling,
        policy.max_grad_norm_fp,
        &policy.trusted_pubkeys,
    )?;

    let final_accumulator_hash = acc.accumulator_hash();
    let nostr_event_id = Digest32::from_hex(&req.bundle.nostr_event.id).map_err(|err| {
        RsiEvidenceError::InvalidDigest {
            field: "nostr_event.id",
            reason: err.to_string(),
        }
    })?;
    let parsed_content = req.bundle.nostr_event.parsed_content()?;
    let delta_bundle_digest_hex =
        parsed_content
            .delta_bundle_digest
            .as_deref()
            .ok_or_else(|| RsiEvidenceError::InvalidDigest {
                field: "nostr_event.content.delta_bundle_digest",
                reason: "delta_bundle_digest ausente no conteúdo do evento Nostr".to_string(),
            })?;
    let delta_bundle_digest = Digest32::from_hex(delta_bundle_digest_hex).map_err(|err| {
        RsiEvidenceError::InvalidDigest {
            field: "nostr_event.content.delta_bundle_digest",
            reason: err.to_string(),
        }
    })?;
    let bundle_header_digest = compute_bundle_header_digest(&req.bundle)?;
    let publisher_pubkey = req.bundle.nostr_event.pubkey.clone();
    let created_at = req.bundle.nostr_event.created_at;

    // 2. Inspeciona o manifesto de pesos e deriva deterministicamente o ProposalScope (fail-closed).
    //    `req.scope` fornecido pelo chamador é estritamente ignorado; manifestos ausentes falham
    //    em modo fechado para `ProposalScope::ProtectedWeights`.
    let (derived_scope, manifest_digest) = if let Some(manifest) = &req.artifact_manifest {
        let manifest_digest = manifest.verify_authenticated(
            &req.new_weights_cid,
            &delta_bundle_digest,
            &req.bundle.nostr_event.id,
            &publisher_pubkey,
            req.bundle.steps.len() as u64,
        )?;
        (manifest.derive_scope(), manifest_digest)
    } else {
        let synthetic = WeightArtifactManifest {
            weights_cid: req.new_weights_cid.clone(),
            target_layers: vec!["protected_weights".to_string()],
            modifies_protected_weights: true,
            modifies_constitution: false,
            parameter_delta_count: req.bundle.steps.len() as u64,
            artifact_payload_digest: Some(delta_bundle_digest.to_hex()),
            nostr_event_id: Some(req.bundle.nostr_event.id.clone()),
            publisher_signature: None,
        };
        (
            ProposalScope::ProtectedWeights,
            synthetic.canonical_digest()?,
        )
    };

    // 3. Constrói a proposta canônica vinculada ao final_accumulator_hash e ao escopo derivado.
    let proposal = SelfImprovementProposal::new_with_scope(
        req.proposer_id,
        req.description,
        req.new_weights_cid,
        final_accumulator_hash,
        created_at,
        derived_scope,
    );
    let issued_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(created_at);

    let event_id_hex = nostr_event_id.to_hex();
    let final_acc_hex = final_accumulator_hash.to_hex();
    let proposal_id_hex = proposal.proposal_id.to_hex();

    let journal_request = RecordGatewayEventRequest {
        event_id: event_id_hex.clone(),
        final_accumulator_hash: final_acc_hex.clone(),
        publisher_pubkey,
        created_at,
        chain_id: GATEWAY_CHAIN_ID.to_string(),
        proposal_id: proposal_id_hex,
        envelope_hash: None,
        recorded_at: issued_at,
    };

    Ok(VerifiedIngestStage {
        proposal,
        final_accumulator_hash,
        delta_bundle_digest,
        bundle_header_digest,
        nostr_event_id,
        derived_scope,
        manifest_digest,
        issued_at,
        event_id_hex,
        final_acc_hex,
        journal_request,
    })
}

/// Serviço principal de verificação RSI do L4 Governance Gateway.
///
/// Autentica pacotes NIP-01 BIP-340 `kind:39000`, impõe listas de publicadores confiáveis,
/// valida metadados e `ConvergenceBounds`, bloqueia repetições via [`ReplayJournalActor`]
/// em SQLite WAL e emite certificados híbridos [`RsiAdmissionCertificate`].
pub struct L4GatewayService<K: GatewayKeyProvider> {
    keystore: Arc<K>,
    policy: Arc<RsiVerificationPolicy>,
    slh_dsa_trust_policy: Arc<SlhDsaContingencyTrustPolicy>,
    journal: ReplayJournalHandle,
    cpu_semaphore: Arc<Semaphore>,
    verified_events: AtomicUsize,
}

impl<K: GatewayKeyProvider> L4GatewayService<K> {
    pub fn new(
        keystore: K,
        policy: RsiVerificationPolicy,
        replay_store_path: impl AsRef<Path>,
    ) -> Result<Self, GatewayError> {
        let replay_store = PersistentReplayStore::open(replay_store_path)?;
        let verified_events = AtomicUsize::new(replay_store.verified_event_count());
        let journal = ReplayJournalActor::spawn(
            replay_store,
            DEFAULT_JOURNAL_CHANNEL_CAPACITY,
            DEFAULT_JOURNAL_BACKPRESSURE_TIMEOUT,
        )?;
        Ok(Self {
            keystore: Arc::new(keystore),
            policy: Arc::new(policy),
            slh_dsa_trust_policy: Arc::new(SlhDsaContingencyTrustPolicy::fail_closed()),
            journal,
            cpu_semaphore: Arc::new(Semaphore::new(default_cpu_concurrency())),
            verified_events,
        })
    }

    /// Configura explicitamente a política de confiança `SLH-DSA-SHA2-128s` para a rota
    /// de contingência L4. Sem esta configuração explícita, o serviço permanece fail-closed.
    pub fn with_slh_dsa_trust_policy(mut self, trust_policy: SlhDsaContingencyTrustPolicy) -> Self {
        self.slh_dsa_trust_policy = Arc::new(trust_policy);
        self
    }

    /// Retorna a política de confiança `SLH-DSA-SHA2-128s` configurada no gateway.
    pub fn slh_dsa_trust_policy(&self) -> &SlhDsaContingencyTrustPolicy {
        &self.slh_dsa_trust_policy
    }

    #[cfg(test)]
    pub(crate) fn with_journal_handle_for_test(
        keystore: K,
        policy: RsiVerificationPolicy,
        journal: ReplayJournalHandle,
    ) -> Self {
        Self {
            keystore: Arc::new(keystore),
            policy: Arc::new(policy),
            slh_dsa_trust_policy: Arc::new(SlhDsaContingencyTrustPolicy::fail_closed()),
            journal,
            cpu_semaphore: Arc::new(Semaphore::new(default_cpu_concurrency())),
            verified_events: AtomicUsize::new(0),
        }
    }

    pub fn gateway_id(&self) -> &str {
        self.keystore.gateway_id()
    }

    pub fn trust_root(&self) -> GatewayTrustRoot {
        self.keystore.trust_root()
    }

    pub fn verified_event_count(&self) -> usize {
        self.verified_events.load(Ordering::Acquire)
    }

    /// Verifica de forma síncrona a prontidão do keystore e do ator do diário SQLite WAL.
    pub fn check_readiness(&self) -> Result<(), &'static str> {
        if !self.keystore.is_ready() {
            return Err("keystore_unavailable");
        }
        if !self.journal.is_alive() {
            return Err("replay_store_unavailable");
        }
        self.journal
            .health_check_blocking()
            .map_err(|_| "replay_store_unavailable")?;
        Ok(())
    }

    /// Verifica de forma assíncrona a prontidão do keystore e do ator do diário SQLite WAL
    /// sem utilizar `std::sync::Mutex::try_lock()`.
    pub async fn check_readiness_async(&self) -> Result<(), &'static str> {
        if !self.keystore.is_ready() {
            return Err("keystore_unavailable");
        }
        if !self.journal.is_alive() {
            return Err("replay_store_unavailable");
        }
        if self.journal.is_busy_and_healthy() {
            return Ok(());
        }
        self.journal
            .health_check()
            .await
            .map_err(|_| "replay_store_unavailable")?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn shutdown_journal_actor_for_test(&self) {
        self.journal.shutdown_for_test();
    }

    /// Wrapper síncrono que verifica um pacote RSI v2, persiste as marcas de repetição no
    /// ator do diário e emite um certificado híbrido de admissão.
    pub fn ingest_and_certify(
        &self,
        req: IngestRsiRequest,
    ) -> Result<IngestRsiResponse, GatewayError> {
        let verified = verify_and_build_proposal(&self.policy, req)?;
        let verified_count = self
            .journal
            .record_gateway_event_blocking(verified.journal_request)
            .map_err(map_journal_error)?;
        self.verified_events
            .store(verified_count, Ordering::Release);

        let certificate = self.keystore.issue_certificate(
            verified.proposal.proposal_id,
            verified.final_accumulator_hash,
            verified.delta_bundle_digest,
            verified.nostr_event_id,
            verified.derived_scope,
            verified.manifest_digest,
            verified.issued_at,
        )?;

        Ok(IngestRsiResponse {
            proposal: verified.proposal,
            certificate,
            certified_scope: verified.derived_scope,
            manifest_digest: verified.manifest_digest.to_hex(),
            final_accumulator_hash: verified.final_acc_hex,
            delta_bundle_digest: verified.delta_bundle_digest.to_hex(),
            bundle_header_digest: verified.bundle_header_digest.to_hex(),
            nostr_event_id: verified.event_id_hex,
        })
    }

    /// Executa a ingestão e certificação RSI em três estágios assíncronos sem bloquear
    /// as threads de trabalho do runtime Tokio:
    /// 1. Verificação e construção de proposta em `spawn_blocking` sob semáforo de CPU.
    /// 2. Persistência atômica de repetição via [`ReplayJournalActor`] sem reter threads bloqueantes.
    /// 3. Assinatura híbrida ML-DSA-65 + Ed25519 em `spawn_blocking` sob semáforo de CPU.
    pub async fn ingest_and_certify_async(
        &self,
        req: IngestRsiRequest,
    ) -> Result<IngestRsiResponse, GatewayError>
    where
        K: 'static,
    {
        // Estágio 1: validação, verificação de evidência e derivação de escopo em spawn_blocking.
        let verified = {
            let _permit = self
                .cpu_semaphore
                .acquire()
                .await
                .map_err(|_| GatewayError::TaskJoin("semáforo de CPU encerrado".to_string()))?;
            let policy = Arc::clone(&self.policy);
            tokio::task::spawn_blocking(move || verify_and_build_proposal(&policy, req))
                .await
                .map_err(|e| GatewayError::TaskJoin(e.to_string()))??
        };

        // Estágio 2: commit transacional no ator escritor único sem reter thread do pool bloqueante.
        let verified_count = self
            .journal
            .record_gateway_event(verified.journal_request)
            .await
            .map_err(map_journal_error)?;
        self.verified_events
            .store(verified_count, Ordering::Release);

        // Estágio 3: assinatura ML-DSA-65 + Ed25519 em paralelo via spawn_blocking.
        let certificate = {
            let _permit = self
                .cpu_semaphore
                .acquire()
                .await
                .map_err(|_| GatewayError::TaskJoin("semáforo de CPU encerrado".to_string()))?;
            let keystore = Arc::clone(&self.keystore);
            let proposal_id = verified.proposal.proposal_id;
            let final_accumulator_hash = verified.final_accumulator_hash;
            let delta_bundle_digest = verified.delta_bundle_digest;
            let nostr_event_id = verified.nostr_event_id;
            let derived_scope = verified.derived_scope;
            let manifest_digest = verified.manifest_digest;
            let issued_at = verified.issued_at;
            tokio::task::spawn_blocking(move || {
                keystore.issue_certificate(
                    proposal_id,
                    final_accumulator_hash,
                    delta_bundle_digest,
                    nostr_event_id,
                    derived_scope,
                    manifest_digest,
                    issued_at,
                )
            })
            .await
            .map_err(|e| GatewayError::TaskJoin(e.to_string()))??
        };

        Ok(IngestRsiResponse {
            proposal: verified.proposal,
            certificate,
            certified_scope: verified.derived_scope,
            manifest_digest: verified.manifest_digest.to_hex(),
            final_accumulator_hash: verified.final_acc_hex,
            delta_bundle_digest: verified.delta_bundle_digest.to_hex(),
            bundle_header_digest: verified.bundle_header_digest.to_hex(),
            nostr_event_id: verified.event_id_hex,
        })
    }

    /// Verifica off-chain (política fail-closed, payload canônico e FIPS 205) fora do ator
    /// SQLite WAL e persiste atomicamente o envelope verificado e eventual rotação emergencial
    /// `SLH-DSA-SHA2-128s` em uma única transação SQLite WAL `BEGIN IMMEDIATE` (variante síncrona).
    pub fn submit_slh_dsa_contingency(
        &self,
        req: SlhDsaContingencyRequest,
    ) -> Result<SlhDsaContingencyResponse, GatewayError> {
        let parsed = parse_slh_dsa_contingency_request(req, self.gateway_id())?;
        let verified = verify_slh_dsa_contingency_envelope(
            &parsed.chain_id,
            parsed.rotation_epoch,
            &parsed.payload,
            &parsed.public_key,
            &parsed.signature,
            &parsed.fips205_context,
            parsed.quorum_root_commitment,
            parsed.recorded_at,
            &self.slh_dsa_trust_policy,
            parsed.emergency_rotation.as_ref(),
        )
        .map_err(|err| GatewayError::Replay(ReplayError::from(err)))?;
        let (entry, emergency_rotation_recorded) = self
            .journal
            .record_verified_slh_dsa_contingency_atomic_blocking(verified)
            .map_err(map_journal_error)?;

        Ok(SlhDsaContingencyResponse {
            entry,
            emergency_rotation_recorded,
        })
    }

    /// Verifica off-chain (política fail-closed, payload canônico e FIPS 205) em
    /// `tokio::task::spawn_blocking` sob `self.cpu_semaphore` e envia apenas o
    /// [`arkhe_governance_journal::VerifiedSlhDsaContingencyEnvelope`] ao [`ReplayJournalActor`]
    /// para persistência atômica `BEGIN IMMEDIATE` (variante assíncrona).
    pub async fn submit_slh_dsa_contingency_async(
        &self,
        req: SlhDsaContingencyRequest,
    ) -> Result<SlhDsaContingencyResponse, GatewayError> {
        let parsed = parse_slh_dsa_contingency_request(req, self.gateway_id())?;

        // Estágio 1: verificação criptográfica FIPS 205 fora da thread única do SQLite WAL.
        let verified = {
            let _permit = self
                .cpu_semaphore
                .acquire()
                .await
                .map_err(|_| GatewayError::TaskJoin("semáforo de CPU encerrado".to_string()))?;
            let trust_policy = Arc::clone(&self.slh_dsa_trust_policy);
            tokio::task::spawn_blocking(move || {
                verify_slh_dsa_contingency_envelope(
                    &parsed.chain_id,
                    parsed.rotation_epoch,
                    &parsed.payload,
                    &parsed.public_key,
                    &parsed.signature,
                    &parsed.fips205_context,
                    parsed.quorum_root_commitment,
                    parsed.recorded_at,
                    &trust_policy,
                    parsed.emergency_rotation.as_ref(),
                )
                .map_err(|err| GatewayError::Replay(ReplayError::from(err)))
            })
            .await
            .map_err(|e| GatewayError::TaskJoin(e.to_string()))??
        };

        // Estágio 2: commit transacional BEGIN IMMEDIATE no ator escritor único.
        let (entry, emergency_rotation_recorded) = self
            .journal
            .record_verified_slh_dsa_contingency_atomic(verified)
            .await
            .map_err(map_journal_error)?;

        Ok(SlhDsaContingencyResponse {
            entry,
            emergency_rotation_recorded,
        })
    }

    /// Registra diretamente uma rotação emergencial SLH-DSA no diário SQLite WAL (síncrono).
    pub fn record_slh_dsa_emergency_rotation(
        &self,
        req: RecordSlhDsaEmergencyRotationRequest,
    ) -> Result<(), GatewayError> {
        self.journal
            .record_slh_dsa_emergency_rotation_blocking(req)
            .map_err(map_journal_error)
    }

    /// Registra diretamente uma rotação emergencial SLH-DSA no diário SQLite WAL (assíncrono).
    pub async fn record_slh_dsa_emergency_rotation_async(
        &self,
        req: RecordSlhDsaEmergencyRotationRequest,
    ) -> Result<(), GatewayError> {
        self.journal
            .record_slh_dsa_emergency_rotation(req)
            .await
            .map_err(map_journal_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::IsolatedGatewayKeystore;

    #[tokio::test]
    async fn readiness_detects_closed_journal_actor_channel() {
        let store_path = std::env::temp_dir().join(format!(
            "l4_gateway_actor_readiness_{}_{}.sqlite",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));

        let service = L4GatewayService::new(
            IsolatedGatewayKeystore::generate("gw-actor-readiness-test"),
            RsiVerificationPolicy::with_training_defaults(Vec::new()),
            &store_path,
        )
        .unwrap();

        assert_eq!(service.verified_event_count(), 0);
        assert_eq!(service.check_readiness_async().await, Ok(()));
        assert_eq!(service.check_readiness(), Ok(()));

        service.shutdown_journal_actor_for_test();
        assert_eq!(
            service.check_readiness_async().await,
            Err("replay_store_unavailable")
        );
        assert_eq!(service.check_readiness(), Err("replay_store_unavailable"));

        let _ = std::fs::remove_file(&store_path);
        let _ = std::fs::remove_file(store_path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(store_path.with_extension("sqlite-shm"));
    }
}

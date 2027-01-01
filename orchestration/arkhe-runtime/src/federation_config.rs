//! Contratos de configuração, erros fail-closed e tipos públicos da federação L10 (`arkhe-runtime`).

use crate::emergent_aggregator::EmergentPolicyBudget;
use crate::federation_wal::{DurabilityPolicyError, DurabilityProfile, ENV_DURABILITY_PROFILE};
use arkhe_core::formal_proof::AuthorityToken as CoreAuthorityToken;
use arkhe_federation_proto::{
    validate_workload_identity_against_trusted, validate_workload_identity_binding,
    CrossValidationAttestation, MtlsMaterials, WorkloadIdentityBinding, DEFAULT_RPC_TIMEOUT,
};
use arkhe_lease_distributor::{keccak256_bytes, OnChainOperationalEnvelope};
use arkhe_verify_core::federation::{FederatedReceiptBundle, VerifiedFederatedReceipt};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, env, net::SocketAddr, path::PathBuf, time::Duration};
use thiserror::Error;

/// Relatório de pré-aquecimento dos canais mTLS persistentes de todos os hubs regionais.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrewarmReport {
    /// Total de endpoints únicos identificados na configuração.
    pub total_endpoints: usize,
    /// Quantidade de endpoints aquecidos com sucesso.
    pub warmed_endpoints: usize,
    /// Endpoints que falharam durante o pré-aquecimento (`(url, motivo)`).
    pub failed_endpoints: Vec<(String, String)>,
}

/// Structured audit metadata returned with every federated execution outcome.
/// Persistence is performed exclusively via [`crate::emergent_aggregator::CorrelatedAuditSink`] (never `println!`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederationAuditEvent {
    pub instance_id: String,
    pub region_id: String,
    pub correlation_id: String,
    pub logical_clock: u64,
    pub event: String,
    pub stage: String,
    pub protocol_version: String,
    pub expected_protocol_version: String,
    pub intent_digest: String,
    pub error_code: Option<String>,
    pub reason: Option<String>,
    pub latency_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cognition_hub_id: Option<String>,
    #[serde(default)]
    pub cognition_hedged: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verification_quorum_hubs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anchor_quorum_hubs: Vec<String>,
}

/// Optional endpoint configuration for parallel TEE receipt anchoring (`arkhe-evidence-service`).
#[derive(Debug, Clone)]
pub struct EvidenceAnchorEndpoint {
    pub url: String,
    pub server_domain: String,
    pub verifying_key: VerifyingKey,
}

/// Typed regional hub endpoint for `k-of-n` multi-hub cross-validation, quorum commit, and collective quarantine.
#[derive(Debug, Clone)]
pub struct RegionalHubEndpoint {
    pub hub_id: String,
    pub region_id: String,
    pub cognition_url: String,
    pub cognition_server_domain: String,
    pub cognition_verifying_key: VerifyingKey,
    pub verifier_url: String,
    pub verifier_server_domain: String,
    pub verifier_verifying_key: VerifyingKey,
    pub evidence_anchor: Option<EvidenceAnchorEndpoint>,
    pub quarantine_url: Option<String>,
    pub quarantine_server_domain: Option<String>,
    pub hub_verifying_key: VerifyingKey,
}

/// Fail-closed multi-hub configuration for the 5-layer mTLS gRPC federation mesh (Layer L10).
#[derive(Debug, Clone)]
pub struct FederationConfig {
    pub instance_id: String,
    pub region_id: String,
    pub regional_hubs: Vec<RegionalHubEndpoint>,
    pub quorum_k: usize,
    pub quorum_n: usize,
    pub trusted_quarantine_signers: Vec<VerifyingKey>,
    pub gateway_verifying_key: VerifyingKey,
    pub runtime_signing_key: SigningKey,
    pub mtls: MtlsMaterials,
    pub tenant_id: String,
    pub rpc_timeout: Duration,
    pub quarantine_listen_addr: Option<SocketAddr>,
    pub quarantine_allowed_peers: Vec<String>,
    pub correlated_audit_path: Option<PathBuf>,
    pub emergent_policy_budget: EmergentPolicyBudget,
    pub seam_s7: Option<SeamS7PublisherConfig>,
    pub fleet_ood_reporter: Option<FleetOodReporterConfig>,
    /// Budget global de SLA (ms) para revogação em cascata Seam S7 (padrão 500 ms federado; configurável para 100 ms físico).
    pub cascade_revocation_sla_ms: u64,
    /// Identidade de workload atestada da instância local (obrigatória em produção).
    pub local_workload_identity: Option<WorkloadIdentityBinding>,
    /// Lista fechada de identidades de workload confiáveis aceitas pelo hub em modo fail-closed.
    pub trusted_workloads: Vec<WorkloadIdentityBinding>,
    /// Perfil de durabilidade explícito do coordenador (`None` resolve via `ARKHE_DURABILITY_PROFILE`).
    pub durability_profile: Option<DurabilityProfile>,
}

/// Fail-closed errors returned when any layer of the federated pipeline rejects or fails.
#[derive(Debug, Error)]
pub enum FederationError {
    #[error("FAIL_CLOSED: invalid federation configuration: {0}")]
    InvalidConfig(String),
    #[error("FAIL_CLOSED: network quarantine active (order={order_id}, reason={reason})")]
    NetworkQuarantined { order_id: String, reason: String },
    #[error("FAIL_CLOSED: protocol version mismatch: expected '{expected}', got '{actual}'")]
    ProtocolVersionMismatch { expected: String, actual: String },
    #[error("FAIL_CLOSED: cryptographic contract verification failed at {stage}: {reason}")]
    ContractRejected { stage: &'static str, reason: String },
    #[error("FAIL_CLOSED: upstream service unavailable at {stage}: {reason}")]
    ServiceUnavailable { stage: &'static str, reason: String },
    #[error("FAIL_CLOSED: k-of-n quorum not met at {stage} (required={required}, achieved={achieved}): {reason}")]
    QuorumNotMet {
        stage: &'static str,
        required: usize,
        achieved: usize,
        reason: String,
    },
    #[error("FAIL_CLOSED: formal verification rejected proposal (code={code}, reason={reason})")]
    FormalVerdictRejected { code: i32, reason: String },
    #[error("FAIL_CLOSED: containment gate rejected work: {0}")]
    ContainmentRejected(String),
    #[error("FAIL_CLOSED: ACAL epistemic gate rejected authority issuance: {reason}")]
    AcalEpistemicViolation { reason: String },
    #[error("FAIL_CLOSED: emergent fleet invariant violated: {reason}")]
    EmergentInvariantViolated { reason: String },
    #[error("FAIL_CLOSED: evidence persistence failed: {0}")]
    EvidenceCommitFailed(String),
    #[error("FAIL_CLOSED: correlated audit sink failed: {0}")]
    AuditSinkFailed(String),
    #[error("FAIL_CLOSED: execution dispatch failed: {0}")]
    ExecutionFailed(String),
    #[error("FAIL_CLOSED: offline receipt verification failed: {0}")]
    ReceiptVerificationFailed(String),
    #[error("FAIL_CLOSED: Seam S7 authority publication failed: {reason}")]
    SeamS7PublicationFailed { reason: String },
    #[error("FAIL_CLOSED: Seam S7 cascade revocation failed: {reason}")]
    SeamS7RevocationFailed { reason: String },
    #[error("FAIL_CLOSED: Seam S7 compensating revocation failed for token {token_id} after {stage} rejection ({original_error}): {compensation_error}")]
    SeamS7CompensationFailed {
        stage: &'static str,
        token_id: String,
        original_error: String,
        compensation_error: String,
    },
    #[error("FAIL_CLOSED: Seam S7 cascade revocation SLA exceeded (elapsed_ms={elapsed_ms}, sla_ms={sla_ms}, revoked={revoked_count}/{total_tokens}): {reason}")]
    SeamS7RevocationSlaExceeded {
        elapsed_ms: u64,
        sla_ms: u64,
        revoked_count: usize,
        total_tokens: usize,
        reason: String,
    },
    #[error("FAIL_CLOSED: fleet OOD demotion hook report failed: {reason}")]
    FleetOodReportFailed { reason: String },
}

/// Configuração do `OperationalEnvelope` publicado no contrato `SeamS7AuthorityVerifier.sol`
/// após o commit formal L9.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeamS7EnvelopeConfig {
    pub chain_id: u64,
    pub max_latency_ms: u64,
    pub hardware_profile_hash: [u8; 32],
    pub token_ttl_secs: u64,
}

/// Configuração do publicador off-chain L9 -> Seam S7 (`SeamS7AuthorityVerifier.sol`)
/// vinculada ao protocolo de refutação pré-registrado (`prereg_refutation_hash != [0u8; 32]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeamS7PublisherConfig {
    pub rpc_url: String,
    pub contract_address: String,
    pub governance_from: String,
    pub strict: bool,
    pub envelope: SeamS7EnvelopeConfig,
    pub prereg_refutation_hash: [u8; 32],
}

/// Timeout padrão de conexão HTTP (ms) do cliente JSON-RPC `FleetOodDemotionReporter`.
pub const DEFAULT_FLEET_OOD_CONNECT_TIMEOUT_MS: u64 = 5_000;

/// Timeout padrão de requisição HTTP (ms) do cliente JSON-RPC `FleetOodDemotionReporter`.
pub const DEFAULT_FLEET_OOD_REQUEST_TIMEOUT_MS: u64 = 15_000;

/// Budget padrão de SLA (ms) para revogação em cascata de tokens Seam S7 em modo federado.
pub const DEFAULT_CASCADE_REVOCATION_SLA_MS: u64 = 500;

/// Budget estrito de SLA (ms) para revogação em cascata de tokens Seam S7 em modo físico/humanoide.
pub const PHYSICAL_CASCADE_REVOCATION_SLA_MS: u64 = 100;

/// Configuração fail-closed do reporter L10 -> L8 (`AegisPolicyRegistry.reportFleetOodShift`)
/// carregada a partir das variáveis de ambiente canônicas:
/// - `ARKHE_FLEET_OOD_RPC_URL`: URL JSON-RPC (`http://` ou `https://`, sem redirecionamentos).
/// - `ARKHE_FLEET_OOD_REGISTRY_ADDRESS`: endereço EVM hex de 20 bytes não nulo do `AegisPolicyRegistry`.
/// - `ARKHE_FLEET_OOD_REPORTER_SENDER`: endereço EVM hex de 20 bytes não nulo do remetente/signer autorizado (nunca chave privada bruta).
/// - `ARKHE_FLEET_OOD_POLICY_ID`: identificador `bytes32` hex não nulo da política monitorada.
/// - `ARKHE_FLEET_OOD_STRICT`: booleano opcional (`true`/`1` ou `false`/`0`).
/// - `ARKHE_FLEET_OOD_CONNECT_TIMEOUT_MS` / `ARKHE_FLEET_OOD_REQUEST_TIMEOUT_MS`: timeouts HTTP opcionais (> 0).
///
/// Regra fail-closed: quando `ARKHE_FLEET_OOD_STRICT=true` ou quando qualquer configuração
/// parcial `ARKHE_FLEET_OOD_*` for fornecida, a ausência ou erro de parse de qualquer campo
/// obrigatório falha o startup (`Err(...)`) em vez de degradar silenciosamente para `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetOodReporterConfig {
    pub rpc_url: String,
    pub registry_address: String,
    pub reporter_sender: String,
    pub policy_id: [u8; 32],
    pub connect_timeout_ms: u64,
    pub request_timeout_ms: u64,
    pub strict: bool,
}

/// Registro durável de um `AuthorityToken` L8/S7 publicado on-chain e elegível para
/// revogação em cascata sob quarentena L10 ou revogação L9.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedSeamS7Authority {
    pub token_id: String,
    pub proposal_hash: [u8; 32],
    pub model_id: [u8; 32],
    pub message_hash: [u8; 32],
    pub signer_key: [u8; 32],
    pub commit_certificate_digest: [u8; 32],
    pub expires_at: u64,
    pub prereg_refutation_hash: [u8; 32],
    pub envelope: OnChainOperationalEnvelope,
    pub tx_hash: String,
}

/// Complete verified outcome of a 5-layer multi-hub federated execution.
#[derive(Debug, Clone)]
pub struct FederatedExecutionOutcome {
    pub bundle: FederatedReceiptBundle,
    pub verified: VerifiedFederatedReceipt,
    pub authority_token: CoreAuthorityToken,
    pub evidence_anchor_digest: Option<[u8; 32]>,
    pub attestations: Vec<CrossValidationAttestation>,
    pub latency_ms: u64,
    pub audit_event: FederationAuditEvent,
}

/// Per-coordinator default effect profile submitted to [`crate::emergent_aggregator::EmergentEffectAggregator`].
#[derive(Debug, Clone, Copy)]
pub struct EffectProfile {
    pub risk_cost_e6: u64,
    pub resource_delta_e6: u64,
    pub blast_radius_bps: u32,
}

/// Limiar padrão de erro de calibração anti-mimetismo ACAL por instância (`150_000` = 15%).
pub const DEFAULT_MAX_ACAL_CALIBRATION_ERROR_E6: u64 = 150_000;

/// Limiar padrão de divergência de calibração anti-mimetismo entre instâncias da frota (`100_000` = 10%).
pub const DEFAULT_MAX_CROSS_INSTANCE_CALIBRATION_DIVERGENCE_E6: u64 = 100_000;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkloadIdentityBindingJson {
    workload_id: String,
    binary_sha256: String,
    trusted_base_manifest_digest: String,
    compiler_version: String,
}

fn decode_non_zero_digest_hex(field: &str, raw: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    let hex_part = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex_part.len() != 64 {
        return Err(format!(
            "FAIL_CLOSED: {field} deve ter 32 bytes (64 caracteres hex), recebido {} caracteres",
            hex_part.len()
        ));
    }
    let bytes =
        hex::decode(hex_part).map_err(|e| format!("FAIL_CLOSED: hex inválido em {field}: {e}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("FAIL_CLOSED: {field} deve ter exatamente 32 bytes"))?;
    if arr == [0u8; 32] {
        return Err(format!(
            "FAIL_CLOSED: {field} não pode ser um digest todo-zero ([0u8; 32])"
        ));
    }
    Ok(arr.to_vec())
}

pub(crate) fn validate_production_workload_binding(
    kind: &'static str,
    binding: &WorkloadIdentityBinding,
) -> Result<(), String> {
    validate_workload_identity_binding(kind, Some(binding))
        .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
    let compiler = binding.compiler_version.trim();
    if compiler.to_ascii_lowercase().starts_with("rustc-pkg-") {
        return Err(format!(
            "FAIL_CLOSED: {kind} rejeita compiler_version sintético '{compiler}' em produção"
        ));
    }
    Ok(())
}

impl WorkloadIdentityBindingJson {
    fn into_validated_binding(self, kind: &'static str) -> Result<WorkloadIdentityBinding, String> {
        let binding = WorkloadIdentityBinding {
            workload_id: self.workload_id.trim().to_string(),
            binary_sha256: decode_non_zero_digest_hex("binary_sha256", &self.binary_sha256)?,
            trusted_base_manifest_digest: decode_non_zero_digest_hex(
                "trusted_base_manifest_digest",
                &self.trusted_base_manifest_digest,
            )?,
            compiler_version: self.compiler_version.trim().to_string(),
        };
        validate_production_workload_binding(kind, &binding)?;
        Ok(binding)
    }
}

fn read_json_or_file_env(json_var: &str, file_var: &str) -> Result<String, String> {
    let json_val = env::var(json_var).ok();
    let file_val = env::var(file_var).ok();
    let has_json = json_val.as_deref().is_some_and(|v| !v.trim().is_empty());
    let has_file = file_val.as_deref().is_some_and(|v| !v.trim().is_empty());
    if has_json && has_file {
        return Err(format!(
            "FAIL_CLOSED: defina apenas {json_var} ou {file_var}, nunca ambos simultaneamente"
        ));
    }
    if let Some(raw) = json_val {
        if raw.trim().is_empty() {
            return Err(format!("FAIL_CLOSED: {json_var} não pode ser vazio"));
        }
        return Ok(raw);
    }
    if let Some(path) = file_val {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return Err(format!("FAIL_CLOSED: {file_var} não pode ser vazio"));
        }
        let content = std::fs::read_to_string(trimmed)
            .map_err(|e| format!("FAIL_CLOSED: falha ao ler {file_var} ({trimmed}): {e}"))?;
        if content.trim().is_empty() {
            return Err(format!(
                "FAIL_CLOSED: arquivo {file_var} ({trimmed}) está vazio"
            ));
        }
        return Ok(content);
    }
    Err(format!(
        "FAIL_CLOSED: {json_var} (ou {file_var}) é obrigatório para atestação de workload em produção"
    ))
}

fn parse_local_workload_identity_json(raw: &str) -> Result<WorkloadIdentityBinding, String> {
    let parsed: WorkloadIdentityBindingJson = arkhe_verify_core::from_json_str_strict(raw)
        .map_err(|e| {
            format!("FAIL_CLOSED: JSON inválido em ARKHE_FEDERATION_WORKLOAD_IDENTITY_JSON: {e}")
        })?;
    parsed.into_validated_binding("FederationConfig.local_workload_identity")
}

fn load_local_workload_identity_from_env() -> Result<WorkloadIdentityBinding, String> {
    let raw = read_json_or_file_env(
        "ARKHE_FEDERATION_WORKLOAD_IDENTITY_JSON",
        "ARKHE_FEDERATION_WORKLOAD_IDENTITY_FILE",
    )?;
    parse_local_workload_identity_json(&raw)
}

fn parse_trusted_workloads_json(raw: &str) -> Result<Vec<WorkloadIdentityBinding>, String> {
    let parsed: Vec<WorkloadIdentityBindingJson> = arkhe_verify_core::from_json_str_strict(raw)
        .map_err(|e| {
            format!("FAIL_CLOSED: JSON inválido em ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON: {e}")
        })?;
    if parsed.is_empty() {
        return Err(
            "FAIL_CLOSED: ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON deve conter ao menos um workload confiável".into(),
        );
    }
    parsed
        .into_iter()
        .map(|entry| entry.into_validated_binding("FederationConfig.trusted_workloads"))
        .collect()
}

fn load_trusted_workloads_from_env() -> Result<Vec<WorkloadIdentityBinding>, String> {
    let raw = read_json_or_file_env(
        "ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON",
        "ARKHE_FEDERATION_TRUSTED_WORKLOADS_FILE",
    )?;
    parse_trusted_workloads_json(&raw)
}

fn decode_verifying_key_env(var: &str) -> Result<VerifyingKey, String> {
    let raw =
        env::var(var).map_err(|_| format!("FAIL_CLOSED: {var} is required for federation"))?;
    let bytes =
        hex::decode(raw.trim()).map_err(|e| format!("FAIL_CLOSED: invalid hex in {var}: {e}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("FAIL_CLOSED: {var} must be 32 bytes (64 hex chars)"))?;
    VerifyingKey::from_bytes(&arr)
        .map_err(|e| format!("FAIL_CLOSED: invalid Ed25519 verifying key in {var}: {e}"))
}

fn decode_signing_key_env(var: &str) -> Result<SigningKey, String> {
    let raw =
        env::var(var).map_err(|_| format!("FAIL_CLOSED: {var} is required for federation"))?;
    let bytes =
        hex::decode(raw.trim()).map_err(|e| format!("FAIL_CLOSED: invalid hex in {var}: {e}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("FAIL_CLOSED: {var} must be 32 bytes (64 hex chars)"))?;
    Ok(SigningKey::from_bytes(&arr))
}

impl FederationConfig {
    /// Validates the multi-hub quorum policy and mTLS materials in fail-closed mode.
    ///
    /// Rejects:
    /// - `quorum_k == 0`, `quorum_k > quorum_n`, or `quorum_n != regional_hubs.len()`
    /// - empty `instance_id` or `region_id`
    /// - empty mTLS CA, leaf certificate, or private key
    /// - duplicate `hub_id`, duplicate `hub_verifying_key`, or duplicate `verifier_verifying_key`
    /// - non-`https://` hub endpoints
    pub fn validate(&self) -> Result<(), FederationError> {
        if self.instance_id.trim().is_empty() || self.region_id.trim().is_empty() {
            return Err(FederationError::InvalidConfig(
                "instance_id and region_id must be non-empty".into(),
            ));
        }
        if self.regional_hubs.is_empty() {
            return Err(FederationError::InvalidConfig(
                "regional_hubs must contain at least one hub".into(),
            ));
        }
        if self.quorum_k == 0 || self.quorum_k > self.quorum_n {
            return Err(FederationError::InvalidConfig(format!(
                "invalid quorum policy: k={} must satisfy 1 <= k <= n (n={})",
                self.quorum_k, self.quorum_n
            )));
        }
        if self.quorum_n != self.regional_hubs.len() {
            return Err(FederationError::InvalidConfig(format!(
                "quorum_n ({}) does not match regional_hubs.len() ({})",
                self.quorum_n,
                self.regional_hubs.len()
            )));
        }
        if self.mtls.ca_cert_pem.is_empty()
            || self.mtls.cert_pem.is_empty()
            || self.mtls.key_pem.is_empty()
        {
            return Err(FederationError::InvalidConfig(
                "mTLS materials (ca_cert_pem, cert_pem, key_pem) must be non-empty".into(),
            ));
        }

        let mut hub_ids = HashSet::new();
        let mut hub_keys = HashSet::new();
        let mut verifier_keys = HashSet::new();

        for hub in &self.regional_hubs {
            if hub.hub_id.trim().is_empty() || hub.region_id.trim().is_empty() {
                return Err(FederationError::InvalidConfig(
                    "each regional hub must specify non-empty hub_id and region_id".into(),
                ));
            }
            if !hub_ids.insert(hub.hub_id.clone()) {
                return Err(FederationError::InvalidConfig(format!(
                    "duplicate hub_id '{}' in regional_hubs",
                    hub.hub_id
                )));
            }
            if !hub_keys.insert(hub.hub_verifying_key.to_bytes()) {
                return Err(FederationError::InvalidConfig(format!(
                    "duplicate hub_verifying_key detected for hub '{}'",
                    hub.hub_id
                )));
            }
            if !verifier_keys.insert(hub.verifier_verifying_key.to_bytes()) {
                return Err(FederationError::InvalidConfig(format!(
                    "duplicate verifier_verifying_key detected for hub '{}'",
                    hub.hub_id
                )));
            }
            if !hub.cognition_url.starts_with("https://")
                || !hub.verifier_url.starts_with("https://")
            {
                return Err(FederationError::InvalidConfig(format!(
                    "hub '{}' endpoints must use https:// (mTLS)",
                    hub.hub_id
                )));
            }
            if let Some(ref q_url) = hub.quarantine_url {
                if !q_url.starts_with("https://") {
                    return Err(FederationError::InvalidConfig(format!(
                        "hub '{}' quarantine_url must use https:// (mTLS)",
                        hub.hub_id
                    )));
                }
                if hub
                    .quarantine_server_domain
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                {
                    return Err(FederationError::InvalidConfig(format!(
                        "hub '{}' quarantine_server_domain is required when quarantine_url is set",
                        hub.hub_id
                    )));
                }
            }
        }
        if self.quarantine_listen_addr.is_some() {
            if self.quarantine_allowed_peers.is_empty() {
                return Err(FederationError::InvalidConfig(
                    "quarantine_allowed_peers must be non-empty when quarantine_listen_addr is configured".into(),
                ));
            }
            if self
                .correlated_audit_path
                .as_ref()
                .map(|p| p.as_os_str().is_empty())
                .unwrap_or(true)
            {
                return Err(FederationError::InvalidConfig(
                    "correlated_audit_path is required when quarantine_listen_addr is configured"
                        .into(),
                ));
            }
        }
        if let Some(ref seam_s7) = self.seam_s7 {
            seam_s7.validate()?;
        }
        if let Some(ref fleet_ood) = self.fleet_ood_reporter {
            fleet_ood.validate()?;
        }
        if self.cascade_revocation_sla_ms == 0 {
            return Err(FederationError::InvalidConfig(
                "cascade_revocation_sla_ms deve ser maior que zero".into(),
            ));
        }
        if let Some(ref local) = self.local_workload_identity {
            validate_production_workload_binding("FederationConfig.local_workload_identity", local)
                .map_err(FederationError::InvalidConfig)?;
        }
        for workload in &self.trusted_workloads {
            validate_production_workload_binding("FederationConfig.trusted_workloads", workload)
                .map_err(FederationError::InvalidConfig)?;
        }
        Ok(())
    }

    /// Resolve o [`DurabilityProfile`] efetivo do coordenador em modo fail-closed:
    /// usa `self.durability_profile` quando configurado explicitamente ou delega para
    /// [`DurabilityProfile::from_env`] (`ARKHE_DURABILITY_PROFILE`).
    pub fn resolved_durability_profile(&self) -> Result<DurabilityProfile, DurabilityPolicyError> {
        match self.durability_profile {
            Some(profile) => Ok(profile),
            None => DurabilityProfile::from_env(),
        }
    }

    /// Valida em modo fail-closed a atestação de workload obrigatória para execução em produção.
    ///
    /// Exige:
    /// - `local_workload_identity` presente, válido e sem `compiler_version` sintético (`rustc-pkg-*`);
    /// - `trusted_workloads` não vazio, com todas as entradas válidas;
    /// - `local_workload_identity` contido explicitamente na allowlist `trusted_workloads`.
    pub fn validate_production_workload_attestation(
        &self,
    ) -> Result<(&WorkloadIdentityBinding, &[WorkloadIdentityBinding]), String> {
        let local = self.local_workload_identity.as_ref().ok_or_else(|| {
            "FAIL_CLOSED: local_workload_identity é obrigatório em produção (sem fallback sintético)"
                .to_string()
        })?;
        validate_production_workload_binding("FederationConfig.local_workload_identity", local)?;
        if self.trusted_workloads.is_empty() {
            return Err(
                "FAIL_CLOSED: trusted_workloads não pode ser vazio em produção".to_string(),
            );
        }
        for workload in &self.trusted_workloads {
            validate_production_workload_binding("FederationConfig.trusted_workloads", workload)?;
        }
        validate_workload_identity_against_trusted(
            "FederationConfig.local_workload_identity",
            Some(local),
            &self.trusted_workloads,
        )
        .map_err(|e| {
            format!(
                "FAIL_CLOSED: local_workload_identity não pertence à allowlist trusted_workloads: {e}"
            )
        })?;
        Ok((local, self.trusted_workloads.as_slice()))
    }

    /// Loads federation configuration from environment variables.
    /// Returns `Ok(None)` when `ARKHE_COGNITION_GRPC_URL` is unset.
    /// Fails closed (`Err`) if federation is enabled but any required mTLS/key variable is missing.
    pub fn from_env(tenant_id: &str) -> Result<Option<Self>, String> {
        let Ok(cognition_url) = env::var("ARKHE_COGNITION_GRPC_URL") else {
            return Ok(None);
        };
        if cognition_url.trim().is_empty() {
            return Ok(None);
        }

        let cognition_server_domain = env::var("ARKHE_COGNITION_SERVER_DOMAIN")
            .unwrap_or_else(|_| "cognition.arkhe.local".into());

        let ca_path = env::var("ARKHE_FEDERATION_MTLS_CA_CERT")
            .map_err(|_| "FAIL_CLOSED: ARKHE_FEDERATION_MTLS_CA_CERT is required")?;
        let cert_path = env::var("ARKHE_FEDERATION_MTLS_CERT")
            .map_err(|_| "FAIL_CLOSED: ARKHE_FEDERATION_MTLS_CERT is required")?;
        let key_path = env::var("ARKHE_FEDERATION_MTLS_KEY")
            .map_err(|_| "FAIL_CLOSED: ARKHE_FEDERATION_MTLS_KEY is required")?;

        let mtls = MtlsMaterials {
            ca_cert_pem: std::fs::read(&ca_path)
                .map_err(|e| format!("FAIL_CLOSED: failed to read {ca_path}: {e}"))?,
            cert_pem: std::fs::read(&cert_path)
                .map_err(|e| format!("FAIL_CLOSED: failed to read {cert_path}: {e}"))?,
            key_pem: std::fs::read(&key_path)
                .map_err(|e| format!("FAIL_CLOSED: failed to read {key_path}: {e}"))?,
        };

        let cognition_verifying_key = decode_verifying_key_env("ARKHE_COGNITION_PUBKEY_HEX")?;
        let gateway_verifying_key = decode_verifying_key_env("ARKHE_GATEWAY_PUBKEY_HEX")?;
        let runtime_signing_key = decode_signing_key_env("ARKHE_RUNTIME_SIGNING_KEY_HEX")?;

        let instance_id =
            env::var("ARKHE_INSTANCE_ID").unwrap_or_else(|_| "arkhe-runtime-1".into());
        let region_id = env::var("ARKHE_REGION_ID").unwrap_or_else(|_| "region-default".into());
        let hub_id = env::var("ARKHE_HUB_ID").unwrap_or_else(|_| "hub-primary".into());

        let evidence_anchor = match env::var("ARKHE_EVIDENCE_ANCHOR_GRPC_URL") {
            Ok(url) if !url.trim().is_empty() => Some(EvidenceAnchorEndpoint {
                url,
                server_domain: env::var("ARKHE_EVIDENCE_ANCHOR_SERVER_DOMAIN")
                    .unwrap_or_else(|_| "anchor.arkhe.local".into()),
                verifying_key: decode_verifying_key_env("ARKHE_EVIDENCE_ANCHOR_PUBKEY_HEX")?,
            }),
            _ => None,
        };

        let rpc_timeout = env::var("ARKHE_FEDERATION_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&ms| ms > 0)
            .map(Duration::from_millis)
            .unwrap_or(DEFAULT_RPC_TIMEOUT);

        let quarantine_listen_addr = match env::var("ARKHE_QUARANTINE_LISTEN_ADDR") {
            Ok(raw) if !raw.trim().is_empty() => {
                Some(raw.trim().parse::<SocketAddr>().map_err(|e| {
                    format!("FAIL_CLOSED: invalid ARKHE_QUARANTINE_LISTEN_ADDR: {e}")
                })?)
            }
            _ => None,
        };
        let quarantine_allowed_peers: Vec<String> = env::var("ARKHE_QUARANTINE_ALLOWED_PEERS")
            .ok()
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        let correlated_audit_raw = env::var("ARKHE_CORRELATED_AUDIT_PATH").map_err(|_| {
            "FAIL_CLOSED: ARKHE_CORRELATED_AUDIT_PATH is required for durable L10 federation audit"
        })?;
        if correlated_audit_raw.trim().is_empty() {
            return Err("FAIL_CLOSED: ARKHE_CORRELATED_AUDIT_PATH must be non-empty".into());
        }
        let correlated_audit_path = Some(PathBuf::from(correlated_audit_raw.trim()));
        let emergent_policy_budget = EmergentPolicyBudget::from_env()?;

        let (regional_hubs, quorum_k, mut trusted_quarantine_signers) = if let Ok(raw_quorum) =
            env::var("ARKHE_VERIFIER_QUORUM")
        {
            let mut hubs = Vec::new();
            let mut signers = vec![gateway_verifying_key];
            for (idx, entry) in raw_quorum
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .enumerate()
            {
                let parts: Vec<&str> = entry.split('|').collect();
                if parts.len() != 3 && parts.len() != 5 {
                    return Err(
                        "FAIL_CLOSED: ARKHE_VERIFIER_QUORUM entries must be url|domain|pubkey_hex[|quarantine_url|quarantine_domain]"
                            .into(),
                    );
                }
                let key_bytes = hex::decode(parts[2].trim())
                    .map_err(|e| format!("FAIL_CLOSED: invalid quorum pubkey hex: {e}"))?;
                let arr: [u8; 32] = key_bytes
                    .try_into()
                    .map_err(|_| "FAIL_CLOSED: quorum pubkey must be 32 bytes".to_string())?;
                let verifying_key = VerifyingKey::from_bytes(&arr)
                    .map_err(|e| format!("FAIL_CLOSED: invalid quorum Ed25519 key: {e}"))?;
                if !signers.contains(&verifying_key) {
                    signers.push(verifying_key);
                }
                let (q_url, q_domain) = if parts.len() == 5 {
                    let u = parts[3].trim();
                    let d = parts[4].trim();
                    if u.is_empty() || d.is_empty() {
                        return Err(
                            "FAIL_CLOSED: ARKHE_VERIFIER_QUORUM quarantine_url and quarantine_domain must be non-empty when provided".into(),
                        );
                    }
                    (Some(u.to_string()), Some(d.to_string()))
                } else {
                    (
                        env::var(format!("ARKHE_HUB_{idx}_QUARANTINE_URL"))
                            .ok()
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty()),
                        env::var(format!("ARKHE_HUB_{idx}_QUARANTINE_SERVER_DOMAIN"))
                            .ok()
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty()),
                    )
                };
                hubs.push(RegionalHubEndpoint {
                    hub_id: format!("{hub_id}-{idx}"),
                    region_id: region_id.clone(),
                    cognition_url: cognition_url.clone(),
                    cognition_server_domain: cognition_server_domain.clone(),
                    cognition_verifying_key,
                    verifier_url: parts[0].trim().to_string(),
                    verifier_server_domain: parts[1].trim().to_string(),
                    verifier_verifying_key: verifying_key,
                    evidence_anchor: if idx == 0 {
                        evidence_anchor.clone()
                    } else {
                        None
                    },
                    quarantine_url: q_url,
                    quarantine_server_domain: q_domain,
                    hub_verifying_key: verifying_key,
                });
            }
            if hubs.is_empty() {
                return Err("FAIL_CLOSED: ARKHE_VERIFIER_QUORUM is empty".into());
            }
            let k = env::var("ARKHE_VERIFIER_QUORUM_THRESHOLD")
                .ok()
                .and_then(|v| v.parse::<usize>().ok())
                .filter(|&k| k >= 1)
                .unwrap_or_else(|| (hubs.len() / 2) + 1);
            (hubs, k, signers)
        } else {
            let verifier_url = env::var("ARKHE_VERIFIER_GRPC_URL").map_err(|_| {
                "FAIL_CLOSED: ARKHE_VERIFIER_QUORUM or ARKHE_VERIFIER_GRPC_URL is required"
            })?;
            let verifier_server_domain = env::var("ARKHE_VERIFIER_SERVER_DOMAIN")
                .unwrap_or_else(|_| "verifier.arkhe.local".into());
            let verifier_verifying_key = decode_verifying_key_env("ARKHE_VERIFIER_PUBKEY_HEX")?;
            let q_url = env::var("ARKHE_QUARANTINE_GRPC_URL")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let q_domain = env::var("ARKHE_QUARANTINE_SERVER_DOMAIN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let hub = RegionalHubEndpoint {
                hub_id,
                region_id: region_id.clone(),
                cognition_url,
                cognition_server_domain,
                cognition_verifying_key,
                verifier_url,
                verifier_server_domain,
                verifier_verifying_key,
                evidence_anchor,
                quarantine_url: q_url,
                quarantine_server_domain: q_domain,
                hub_verifying_key: verifier_verifying_key,
            };
            (
                vec![hub],
                1,
                vec![gateway_verifying_key, verifier_verifying_key],
            )
        };

        if let Ok(extra_signers) = env::var("ARKHE_TRUSTED_QUARANTINE_KEYS_HEX") {
            for entry in extra_signers
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let bytes = hex::decode(entry).map_err(|e| {
                    format!("FAIL_CLOSED: invalid hex in ARKHE_TRUSTED_QUARANTINE_KEYS_HEX: {e}")
                })?;
                let arr: [u8; 32] = bytes.try_into().map_err(|_| {
                    "FAIL_CLOSED: ARKHE_TRUSTED_QUARANTINE_KEYS_HEX entries must be 32 bytes"
                        .to_string()
                })?;
                let vk = VerifyingKey::from_bytes(&arr).map_err(|e| {
                    format!("FAIL_CLOSED: invalid Ed25519 key in ARKHE_TRUSTED_QUARANTINE_KEYS_HEX: {e}")
                })?;
                if !trusted_quarantine_signers.contains(&vk) {
                    trusted_quarantine_signers.push(vk);
                }
            }
        }

        let seam_s7 = SeamS7PublisherConfig::from_env()?;
        let fleet_ood_reporter = FleetOodReporterConfig::from_env()?;
        let local_workload_identity = load_local_workload_identity_from_env()?;
        let trusted_workloads = load_trusted_workloads_from_env()?;
        let cascade_revocation_sla_ms = match env::var("ARKHE_CASCADE_REVOCATION_SLA_MS") {
            Ok(raw) if !raw.trim().is_empty() => {
                let parsed = raw.trim().parse::<u64>().map_err(|e| {
                    format!("FAIL_CLOSED: ARKHE_CASCADE_REVOCATION_SLA_MS inválido: {e}")
                })?;
                if parsed == 0 {
                    return Err(
                        "FAIL_CLOSED: ARKHE_CASCADE_REVOCATION_SLA_MS deve ser maior que zero"
                            .into(),
                    );
                }
                parsed
            }
            _ => DEFAULT_CASCADE_REVOCATION_SLA_MS,
        };
        let durability_profile = match env::var(ENV_DURABILITY_PROFILE) {
            Ok(raw) if !raw.trim().is_empty() => {
                Some(DurabilityProfile::parse_str(&raw).map_err(|e| e.to_string())?)
            }
            _ => None,
        };
        let quorum_n = regional_hubs.len();
        let cfg = Self {
            instance_id,
            region_id,
            regional_hubs,
            quorum_k,
            quorum_n,
            trusted_quarantine_signers,
            gateway_verifying_key,
            runtime_signing_key,
            mtls,
            tenant_id: tenant_id.to_string(),
            rpc_timeout,
            quarantine_listen_addr,
            quarantine_allowed_peers,
            correlated_audit_path,
            emergent_policy_budget,
            seam_s7,
            fleet_ood_reporter,
            cascade_revocation_sla_ms,
            local_workload_identity: Some(local_workload_identity),
            trusted_workloads,
            durability_profile,
        };
        cfg.validate().map_err(|e| e.to_string())?;
        cfg.validate_production_workload_attestation()?;
        Ok(Some(cfg))
    }
}

impl FederationError {
    #[must_use]
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::NetworkQuarantined { .. } => "NETWORK_QUARANTINED",
            Self::ProtocolVersionMismatch { .. } => "PROTOCOL_VERSION_MISMATCH",
            Self::ContractRejected { .. } => "CONTRACT_REJECTED",
            Self::ServiceUnavailable { .. } => "SERVICE_UNAVAILABLE",
            Self::QuorumNotMet { .. } => "QUORUM_NOT_MET",
            Self::FormalVerdictRejected { .. } => "FORMAL_VERDICT_REJECTED",
            Self::ContainmentRejected(_) => "CONTAINMENT_REJECTED",
            Self::AcalEpistemicViolation { .. } => "ACAL_EPISTEMIC_VIOLATION",
            Self::EmergentInvariantViolated { .. } => "EMERGENT_INVARIANT_VIOLATED",
            Self::EvidenceCommitFailed(_) => "EVIDENCE_COMMIT_FAILED",
            Self::AuditSinkFailed(_) => "AUDIT_SINK_FAILED",
            Self::ExecutionFailed(_) => "EXECUTION_FAILED",
            Self::ReceiptVerificationFailed(_) => "RECEIPT_VERIFICATION_FAILED",
            Self::SeamS7PublicationFailed { .. } => "SEAM_S7_PUBLICATION_FAILED",
            Self::SeamS7RevocationFailed { .. } => "SEAM_S7_REVOCATION_FAILED",
            Self::SeamS7CompensationFailed { .. } => "SEAM_S7_COMPENSATION_FAILED",
            Self::SeamS7RevocationSlaExceeded { .. } => "SEAM_S7_REVOCATION_SLA_EXCEEDED",
            Self::FleetOodReportFailed { .. } => "FLEET_OOD_REPORT_FAILED",
        }
    }
}

impl Default for SeamS7EnvelopeConfig {
    fn default() -> Self {
        Self {
            chain_id: 421_614,
            max_latency_ms: 5_000,
            hardware_profile_hash: keccak256_bytes(b"ARKHE_SEAM_S7_DEFAULT_HARDWARE_PROFILE_V1"),
            token_ttl_secs: 300,
        }
    }
}

fn is_valid_non_zero_evm_address(addr: &str) -> bool {
    let trimmed = addr.trim();
    let Some(hex_part) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    else {
        return false;
    };
    if hex_part.len() != 40 {
        return false;
    }
    match hex::decode(hex_part) {
        Ok(bytes) if bytes.len() == 20 => bytes.iter().any(|&b| b != 0),
        _ => false,
    }
}

fn decode_non_zero_bytes32_env(var: &str) -> Result<[u8; 32], String> {
    let raw = env::var(var)
        .map_err(|_| format!("FAIL_CLOSED: {var} é obrigatório para publicação Seam S7"))?;
    let trimmed = raw.trim();
    let hex_part = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let bytes =
        hex::decode(hex_part).map_err(|e| format!("FAIL_CLOSED: hex inválido em {var}: {e}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("FAIL_CLOSED: {var} deve ter 32 bytes (64 caracteres hex)"))?;
    if arr == [0u8; 32] {
        return Err(format!("FAIL_CLOSED: {var} não pode ser nulo ([0u8; 32])"));
    }
    Ok(arr)
}

pub(crate) fn parse_env_bool_strict(var: &str) -> Result<Option<bool>, String> {
    let Ok(raw) = env::var(var) else {
        return Ok(None);
    };
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return Ok(None);
    }
    match normalized.as_str() {
        "1" | "true" => Ok(Some(true)),
        "0" | "false" => Ok(Some(false)),
        _ => Err(format!(
            "FAIL_CLOSED: valor booleano inválido em {var}: '{raw}'"
        )),
    }
}

impl SeamS7PublisherConfig {
    /// Carrega a configuração do publicador off-chain L9 -> Seam S7 a partir das variáveis
    /// de ambiente `ARKHE_SEAM_S7_*`. Retorna `Ok(None)` somente quando nenhuma variável
    /// `ARKHE_SEAM_S7_*` está definida e `ARKHE_SEAM_S7_STRICT` não está ativo.
    pub fn from_env() -> Result<Option<Self>, String> {
        let strict = parse_env_bool_strict("ARKHE_SEAM_S7_STRICT")?.unwrap_or(false);
        let rpc_url = env::var("ARKHE_SEAM_S7_RPC_URL")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let contract_address = env::var("ARKHE_SEAM_S7_CONTRACT_ADDRESS")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let governance_from = env::var("ARKHE_SEAM_S7_GOVERNANCE_FROM")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let has_prereg = env::var("ARKHE_SEAM_S7_PREREG_REFUTATION_HASH")
            .ok()
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);
        let has_chain_id = env::var("ARKHE_SEAM_S7_CHAIN_ID")
            .ok()
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);
        let has_max_latency = env::var("ARKHE_SEAM_S7_MAX_LATENCY_MS")
            .ok()
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);
        let has_hw_profile = env::var("ARKHE_SEAM_S7_HARDWARE_PROFILE_HASH")
            .ok()
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);

        if !strict
            && rpc_url.is_none()
            && contract_address.is_none()
            && governance_from.is_none()
            && !has_prereg
            && !has_chain_id
            && !has_max_latency
            && !has_hw_profile
        {
            return Ok(None);
        }

        let rpc_url = rpc_url.ok_or_else(|| {
            "FAIL_CLOSED: ARKHE_SEAM_S7_RPC_URL é obrigatório quando Seam S7 está habilitado"
                .to_string()
        })?;
        let contract_address = contract_address.ok_or_else(|| {
            "FAIL_CLOSED: ARKHE_SEAM_S7_CONTRACT_ADDRESS é obrigatório quando Seam S7 está habilitado"
                .to_string()
        })?;
        let governance_from = governance_from.ok_or_else(|| {
            "FAIL_CLOSED: ARKHE_SEAM_S7_GOVERNANCE_FROM é obrigatório quando Seam S7 está habilitado"
                .to_string()
        })?;
        let prereg_refutation_hash =
            decode_non_zero_bytes32_env("ARKHE_SEAM_S7_PREREG_REFUTATION_HASH")?;

        let default_envelope = SeamS7EnvelopeConfig::default();
        let chain_id = match env::var("ARKHE_SEAM_S7_CHAIN_ID") {
            Ok(raw) if !raw.trim().is_empty() => raw
                .trim()
                .parse::<u64>()
                .map_err(|e| format!("FAIL_CLOSED: ARKHE_SEAM_S7_CHAIN_ID inválido: {e}"))?,
            _ => default_envelope.chain_id,
        };
        let max_latency_ms = match env::var("ARKHE_SEAM_S7_MAX_LATENCY_MS") {
            Ok(raw) if !raw.trim().is_empty() => raw
                .trim()
                .parse::<u64>()
                .map_err(|e| format!("FAIL_CLOSED: ARKHE_SEAM_S7_MAX_LATENCY_MS inválido: {e}"))?,
            _ => default_envelope.max_latency_ms,
        };
        let hardware_profile_hash = if has_hw_profile {
            decode_non_zero_bytes32_env("ARKHE_SEAM_S7_HARDWARE_PROFILE_HASH")?
        } else {
            default_envelope.hardware_profile_hash
        };

        let cfg = Self {
            rpc_url,
            contract_address,
            governance_from,
            strict,
            envelope: SeamS7EnvelopeConfig {
                chain_id,
                max_latency_ms,
                hardware_profile_hash,
                token_ttl_secs: default_envelope.token_ttl_secs,
            },
            prereg_refutation_hash,
        };
        cfg.validate()
            .map_err(|e| format!("FAIL_CLOSED: configuração Seam S7 inválida: {e}"))?;
        Ok(Some(cfg))
    }

    /// Valida em modo fail-closed os parâmetros de conexão, endereços EVM, envelope e
    /// `prereg_refutation_hash` não nulo do publicador Seam S7.
    pub fn validate(&self) -> Result<(), FederationError> {
        let rpc = self.rpc_url.trim();
        if !(rpc.starts_with("http://") || rpc.starts_with("https://")) {
            return Err(FederationError::InvalidConfig(
                "seam_s7.rpc_url deve iniciar com http:// ou https://".into(),
            ));
        }
        if !is_valid_non_zero_evm_address(&self.contract_address) {
            return Err(FederationError::InvalidConfig(
                "seam_s7.contract_address deve ser um endereço EVM hex de 20 bytes não nulo".into(),
            ));
        }
        if !is_valid_non_zero_evm_address(&self.governance_from) {
            return Err(FederationError::InvalidConfig(
                "seam_s7.governance_from deve ser um endereço EVM hex de 20 bytes não nulo".into(),
            ));
        }
        if self.prereg_refutation_hash == [0u8; 32] {
            return Err(FederationError::InvalidConfig(
                "seam_s7.prereg_refutation_hash não pode ser nulo ([0u8; 32])".into(),
            ));
        }
        if self.envelope.chain_id == 0 {
            return Err(FederationError::InvalidConfig(
                "seam_s7.envelope.chain_id deve ser maior que zero".into(),
            ));
        }
        if self.envelope.max_latency_ms == 0 {
            return Err(FederationError::InvalidConfig(
                "seam_s7.envelope.max_latency_ms deve ser maior que zero".into(),
            ));
        }
        if self.envelope.hardware_profile_hash == [0u8; 32] {
            return Err(FederationError::InvalidConfig(
                "seam_s7.envelope.hardware_profile_hash não pode ser nulo ([0u8; 32])".into(),
            ));
        }
        if self.envelope.token_ttl_secs == 0 {
            return Err(FederationError::InvalidConfig(
                "seam_s7.envelope.token_ttl_secs deve ser maior que zero".into(),
            ));
        }
        Ok(())
    }
}

impl FleetOodReporterConfig {
    /// Carrega a configuração do reporter L10 -> `AegisPolicyRegistry` a partir das variáveis
    /// de ambiente `ARKHE_FLEET_OOD_*`. Retorna `Ok(None)` somente quando nenhuma variável
    /// `ARKHE_FLEET_OOD_*` está definida e `ARKHE_FLEET_OOD_STRICT` não está ativo.
    pub fn from_env() -> Result<Option<Self>, String> {
        let strict = parse_env_bool_strict("ARKHE_FLEET_OOD_STRICT")?.unwrap_or(false);
        let rpc_url = env::var("ARKHE_FLEET_OOD_RPC_URL")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let registry_address = env::var("ARKHE_FLEET_OOD_REGISTRY_ADDRESS")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let reporter_sender = env::var("ARKHE_FLEET_OOD_REPORTER_SENDER")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let has_policy_id = env::var("ARKHE_FLEET_OOD_POLICY_ID")
            .ok()
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);
        let has_connect_timeout = env::var("ARKHE_FLEET_OOD_CONNECT_TIMEOUT_MS")
            .ok()
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);
        let has_request_timeout = env::var("ARKHE_FLEET_OOD_REQUEST_TIMEOUT_MS")
            .ok()
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);

        if !strict
            && rpc_url.is_none()
            && registry_address.is_none()
            && reporter_sender.is_none()
            && !has_policy_id
            && !has_connect_timeout
            && !has_request_timeout
        {
            return Ok(None);
        }

        let rpc_url = rpc_url.ok_or_else(|| {
            "FAIL_CLOSED: ARKHE_FLEET_OOD_RPC_URL é obrigatório quando FleetOodDemotionReporter está habilitado"
                .to_string()
        })?;
        let registry_address = registry_address.ok_or_else(|| {
            "FAIL_CLOSED: ARKHE_FLEET_OOD_REGISTRY_ADDRESS é obrigatório quando FleetOodDemotionReporter está habilitado"
                .to_string()
        })?;
        let reporter_sender = reporter_sender.ok_or_else(|| {
            "FAIL_CLOSED: ARKHE_FLEET_OOD_REPORTER_SENDER é obrigatório quando FleetOodDemotionReporter está habilitado"
                .to_string()
        })?;
        let policy_id = decode_non_zero_bytes32_env("ARKHE_FLEET_OOD_POLICY_ID")?;

        let connect_timeout_ms = match env::var("ARKHE_FLEET_OOD_CONNECT_TIMEOUT_MS") {
            Ok(raw) if !raw.trim().is_empty() => raw.trim().parse::<u64>().map_err(|e| {
                format!("FAIL_CLOSED: ARKHE_FLEET_OOD_CONNECT_TIMEOUT_MS inválido: {e}")
            })?,
            _ => DEFAULT_FLEET_OOD_CONNECT_TIMEOUT_MS,
        };
        let request_timeout_ms = match env::var("ARKHE_FLEET_OOD_REQUEST_TIMEOUT_MS") {
            Ok(raw) if !raw.trim().is_empty() => raw.trim().parse::<u64>().map_err(|e| {
                format!("FAIL_CLOSED: ARKHE_FLEET_OOD_REQUEST_TIMEOUT_MS inválido: {e}")
            })?,
            _ => DEFAULT_FLEET_OOD_REQUEST_TIMEOUT_MS,
        };

        let cfg = Self {
            rpc_url,
            registry_address,
            reporter_sender,
            policy_id,
            connect_timeout_ms,
            request_timeout_ms,
            strict,
        };
        cfg.validate().map_err(|e| {
            format!("FAIL_CLOSED: configuração FleetOodDemotionReporter inválida: {e}")
        })?;
        Ok(Some(cfg))
    }

    /// Valida em modo fail-closed os parâmetros de conexão, endereços EVM, `policy_id` não nulo
    /// e timeouts positivos do reporter L10 -> `AegisPolicyRegistry`.
    pub fn validate(&self) -> Result<(), FederationError> {
        let rpc = self.rpc_url.trim();
        if !(rpc.starts_with("http://") || rpc.starts_with("https://")) {
            return Err(FederationError::InvalidConfig(
                "fleet_ood_reporter.rpc_url deve iniciar com http:// ou https://".into(),
            ));
        }
        if !is_valid_non_zero_evm_address(&self.registry_address) {
            return Err(FederationError::InvalidConfig(
                "fleet_ood_reporter.registry_address deve ser um endereço EVM hex de 20 bytes não nulo".into(),
            ));
        }
        if !is_valid_non_zero_evm_address(&self.reporter_sender) {
            return Err(FederationError::InvalidConfig(
                "fleet_ood_reporter.reporter_sender deve ser um endereço EVM hex de 20 bytes não nulo".into(),
            ));
        }
        if self.policy_id == [0u8; 32] {
            return Err(FederationError::InvalidConfig(
                "fleet_ood_reporter.policy_id não pode ser nulo ([0u8; 32])".into(),
            ));
        }
        if self.connect_timeout_ms == 0 {
            return Err(FederationError::InvalidConfig(
                "fleet_ood_reporter.connect_timeout_ms deve ser maior que zero".into(),
            ));
        }
        if self.request_timeout_ms == 0 {
            return Err(FederationError::InvalidConfig(
                "fleet_ood_reporter.request_timeout_ms deve ser maior que zero".into(),
            ));
        }
        Ok(())
    }
}

impl Default for EffectProfile {
    fn default() -> Self {
        Self {
            risk_cost_e6: 100_000,
            resource_delta_e6: 100_000,
            blast_radius_bps: 500,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_valid_binding(id: &str) -> WorkloadIdentityBinding {
        WorkloadIdentityBinding {
            workload_id: id.into(),
            binary_sha256: vec![0xaa; 32],
            trusted_base_manifest_digest: vec![0xbb; 32],
            compiler_version: "rustc-1.100.1".into(),
        }
    }

    #[test]
    fn workload_identity_json_rejects_unknown_fields_zero_digests_and_synthetic_compiler() {
        let valid_json = format!(
            r#"{{"workload_id":"arkhe-runtime:prod-1","binary_sha256":"{}","trusted_base_manifest_digest":"{}","compiler_version":"rustc-1.100.1"}}"#,
            hex::encode([0x11u8; 32]),
            hex::encode([0x22u8; 32]),
        );
        let parsed: WorkloadIdentityBindingJson =
            serde_json::from_str(&valid_json).expect("JSON válido deve desserializar");
        let binding = parsed
            .into_validated_binding("test")
            .expect("binding válido deve ser aceito");
        assert_eq!(binding.workload_id, "arkhe-runtime:prod-1");
        assert_eq!(binding.binary_sha256, vec![0x11u8; 32]);
        assert_eq!(binding.trusted_base_manifest_digest, vec![0x22u8; 32]);
        assert_eq!(binding.compiler_version, "rustc-1.100.1");

        // Campo desconhecido deve ser rejeitado por #[serde(deny_unknown_fields)].
        let unknown_field_json = format!(
            r#"{{"workload_id":"arkhe-runtime:prod-1","binary_sha256":"{}","trusted_base_manifest_digest":"{}","compiler_version":"rustc-1.100.1","extra":"nope"}}"#,
            hex::encode([0x11u8; 32]),
            hex::encode([0x22u8; 32]),
        );
        assert!(
            serde_json::from_str::<WorkloadIdentityBindingJson>(&unknown_field_json).is_err(),
            "campo desconhecido deve falhar fechado em esquema fechado"
        );

        // Digest todo-zero deve falhar fechado.
        let zero_digest_json = format!(
            r#"{{"workload_id":"arkhe-runtime:prod-1","binary_sha256":"{}","trusted_base_manifest_digest":"{}","compiler_version":"rustc-1.100.1"}}"#,
            hex::encode([0x00u8; 32]),
            hex::encode([0x22u8; 32]),
        );
        let zero_parsed: WorkloadIdentityBindingJson =
            serde_json::from_str(&zero_digest_json).unwrap();
        assert!(
            zero_parsed.into_validated_binding("test").is_err(),
            "binary_sha256 todo-zero deve falhar fechado"
        );

        // Placeholder sintético rustc-pkg-* deve falhar fechado.
        let synthetic_json = format!(
            r#"{{"workload_id":"arkhe-runtime:prod-1","binary_sha256":"{}","trusted_base_manifest_digest":"{}","compiler_version":"rustc-pkg-0.1.0"}}"#,
            hex::encode([0x11u8; 32]),
            hex::encode([0x22u8; 32]),
        );
        let synthetic_parsed: WorkloadIdentityBindingJson =
            serde_json::from_str(&synthetic_json).unwrap();
        let err = synthetic_parsed
            .into_validated_binding("test")
            .expect_err("compiler_version rustc-pkg-* deve falhar fechado");
        assert!(err.contains("FAIL_CLOSED") && err.contains("rustc-pkg-"));
    }

    #[test]
    fn validate_production_workload_attestation_enforces_membership_and_non_empty() {
        let sk = SigningKey::from_bytes(&[0x42u8; 32]);
        let vk = sk.verifying_key();
        let base_cfg = || FederationConfig {
            instance_id: "prod-1".into(),
            region_id: "sa-east-1".into(),
            regional_hubs: vec![RegionalHubEndpoint {
                hub_id: "hub-0".into(),
                region_id: "sa-east-1".into(),
                cognition_url: "https://127.0.0.1:50051".into(),
                cognition_server_domain: "cognition.arkhe.local".into(),
                cognition_verifying_key: vk,
                verifier_url: "https://127.0.0.1:50052".into(),
                verifier_server_domain: "verifier.arkhe.local".into(),
                verifier_verifying_key: vk,
                evidence_anchor: None,
                quarantine_url: None,
                quarantine_server_domain: None,
                hub_verifying_key: vk,
            }],
            quorum_k: 1,
            quorum_n: 1,
            trusted_quarantine_signers: vec![vk],
            gateway_verifying_key: vk,
            runtime_signing_key: sk.clone(),
            mtls: MtlsMaterials {
                ca_cert_pem: b"ca".to_vec(),
                cert_pem: b"cert".to_vec(),
                key_pem: b"key".to_vec(),
            },
            tenant_id: "tenant-prod".into(),
            rpc_timeout: Duration::from_secs(2),
            quarantine_listen_addr: None,
            quarantine_allowed_peers: vec![],
            correlated_audit_path: None,
            emergent_policy_budget: EmergentPolicyBudget::default(),
            seam_s7: None,
            fleet_ood_reporter: None,
            cascade_revocation_sla_ms: DEFAULT_CASCADE_REVOCATION_SLA_MS,
            local_workload_identity: None,
            trusted_workloads: vec![],
            durability_profile: None,
        };

        // 1. Ausente -> Err
        let cfg_missing = base_cfg();
        assert!(cfg_missing
            .validate_production_workload_attestation()
            .is_err());

        // 2. local presente mas trusted_workloads vazio -> Err
        let mut cfg_empty_trusted = base_cfg();
        cfg_empty_trusted.local_workload_identity =
            Some(sample_valid_binding("arkhe-runtime:prod-1"));
        assert!(cfg_empty_trusted
            .validate_production_workload_attestation()
            .is_err());

        // 3. local fora da allowlist trusted_workloads -> Err
        let mut cfg_unlisted = base_cfg();
        cfg_unlisted.local_workload_identity = Some(sample_valid_binding("arkhe-runtime:prod-1"));
        cfg_unlisted.trusted_workloads = vec![sample_valid_binding("arkhe-runtime:other")];
        assert!(cfg_unlisted
            .validate_production_workload_attestation()
            .is_err());

        // 4. local presente e contido em trusted_workloads -> Ok
        let mut cfg_valid = base_cfg();
        let local = sample_valid_binding("arkhe-runtime:prod-1");
        let peer = sample_valid_binding("arkhe-runtime:prod-2");
        cfg_valid.local_workload_identity = Some(local.clone());
        cfg_valid.trusted_workloads = vec![local.clone(), peer];
        let (got_local, got_trusted) = cfg_valid
            .validate_production_workload_attestation()
            .expect("configuração atestada válida deve passar");
        assert_eq!(got_local, &local);
        assert_eq!(got_trusted.len(), 2);
    }

    #[test]
    fn workload_identity_loaders_reject_duplicate_json_keys() {
        struct EnvGuard {
            saved: Vec<(&'static str, Option<String>)>,
        }
        impl EnvGuard {
            fn capture(vars: &[&'static str]) -> Self {
                let saved = vars.iter().map(|&k| (k, std::env::var(k).ok())).collect();
                for &k in vars {
                    std::env::remove_var(k);
                }
                Self { saved }
            }
        }
        impl Drop for EnvGuard {
            fn drop(&mut self) {
                for (k, v) in &self.saved {
                    match v {
                        Some(val) => std::env::set_var(k, val),
                        None => std::env::remove_var(k),
                    }
                }
            }
        }

        let _guard = EnvGuard::capture(&[
            "ARKHE_FEDERATION_WORKLOAD_IDENTITY_JSON",
            "ARKHE_FEDERATION_WORKLOAD_IDENTITY_FILE",
            "ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON",
            "ARKHE_FEDERATION_TRUSTED_WORKLOADS_FILE",
        ]);

        let dup_local_json = format!(
            r#"{{"workload_id":"arkhe-runtime:prod-1","binary_sha256":"{}","binary_sha256":"{}","trusted_base_manifest_digest":"{}","compiler_version":"rustc-1.100.1"}}"#,
            hex::encode([0x11u8; 32]),
            hex::encode([0x33u8; 32]),
            hex::encode([0x22u8; 32]),
        );
        std::env::set_var("ARKHE_FEDERATION_WORKLOAD_IDENTITY_JSON", &dup_local_json);
        let local_err = load_local_workload_identity_from_env().expect_err(
            "binary_sha256 duplicado em ARKHE_FEDERATION_WORKLOAD_IDENTITY_JSON deve falhar fechado",
        );
        assert!(
            local_err.contains("ARKHE_FEDERATION_WORKLOAD_IDENTITY_JSON")
                && local_err.contains("duplicate JSON object key"),
            "erro deve citar ARKHE_FEDERATION_WORKLOAD_IDENTITY_JSON e duplicate JSON object key, obtido: {local_err}"
        );

        let dup_trusted_json = format!(
            r#"[{{"workload_id":"arkhe-runtime:prod-1","binary_sha256":"{}","binary_sha256":"{}","trusted_base_manifest_digest":"{}","compiler_version":"rustc-1.100.1"}}]"#,
            hex::encode([0x11u8; 32]),
            hex::encode([0x33u8; 32]),
            hex::encode([0x22u8; 32]),
        );
        std::env::set_var("ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON", &dup_trusted_json);
        let trusted_err = load_trusted_workloads_from_env().expect_err(
            "binary_sha256 duplicado em ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON deve falhar fechado",
        );
        assert!(
            trusted_err.contains("ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON")
                && trusted_err.contains("duplicate JSON object key"),
            "erro deve citar ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON e duplicate JSON object key, obtido: {trusted_err}"
        );
    }

    #[test]
    fn workload_identity_env_parsers_reject_duplicate_json_keys() {
        let digest_a = hex::encode([0x11u8; 32]);
        let digest_b = hex::encode([0x22u8; 32]);
        let dup_local = format!(
            r#"{{"workload_id":"arkhe-runtime:prod-1","binary_sha256":"{digest_a}","binary_sha256":"{digest_b}","trusted_base_manifest_digest":"{digest_b}","compiler_version":"rustc-1.100.1"}}"#
        );
        let err_local = parse_local_workload_identity_json(&dup_local).expect_err(
            "chave duplicada em ARKHE_FEDERATION_WORKLOAD_IDENTITY_JSON deve falhar fechado",
        );
        assert!(
            err_local.contains("ARKHE_FEDERATION_WORKLOAD_IDENTITY_JSON"),
            "erro deve citar ARKHE_FEDERATION_WORKLOAD_IDENTITY_JSON: {err_local}"
        );

        let dup_trusted = format!("[{dup_local}]");
        let err_trusted = parse_trusted_workloads_json(&dup_trusted).expect_err(
            "chave duplicada em ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON deve falhar fechado",
        );
        assert!(
            err_trusted.contains("ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON"),
            "erro deve citar ARKHE_FEDERATION_TRUSTED_WORKLOADS_JSON: {err_trusted}"
        );
    }
}

use crate::keystore::GatewayKeyProvider;
use crate::replay_store::{PersistentReplayStore, ReplayError};
use arkhe_ann_spec::{
    compute_bundle_header_digest, verify_rsi_evidence_bundle_with_policy, RsiEvidenceBundle,
    RsiEvidenceError, RsiVerificationPolicy,
};
use arkhe_core::Digest32;
use arkhe_crypto::{CryptoError, GatewayTrustRoot, RsiAdmissionCertificate};
use arkhe_openclaw::{ProposalScope, SelfImprovementProposal};
use k256::schnorr::{
    signature::hazmat::{PrehashSigner, PrehashVerifier},
    Signature, SigningKey, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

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

/// Core L4 RSI verification gateway service.
///
/// Authenticates NIP-01 BIP-340 `kind:39000` bundles, enforces publisher allowlists,
/// validates top-level metadata and `ConvergenceBounds`, blocks replays across restarts,
/// and issues hybrid-signed [`RsiAdmissionCertificate`]s.
pub struct L4GatewayService<K: GatewayKeyProvider> {
    keystore: K,
    policy: RsiVerificationPolicy,
    replay_store: Mutex<PersistentReplayStore>,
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
        Ok(Self {
            keystore,
            policy,
            replay_store: Mutex::new(replay_store),
            verified_events,
        })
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

    /// Verifica a integridade SQLite WAL do `PersistentReplayStore` sem bloquear
    /// sondas `/readyz` quando o mutex está ocupado por uma ingestão ativa, além
    /// do estado do keystore.
    pub fn check_readiness(&self) -> Result<(), &'static str> {
        match self.replay_store.try_lock() {
            Ok(store) => {
                store
                    .health_check()
                    .map_err(|_| "replay_store_unavailable")?;
            }
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return Err("replay_store_unavailable");
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                // Lock está ativamente em uso por uma ingestão em andamento; não bloquear /readyz.
            }
        }
        if !self.keystore.is_ready() {
            return Err("keystore_unavailable");
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn poison_replay_store_lock_for_test(&self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = self.replay_store.lock().unwrap();
            panic!("intentional lock poison for readiness test");
        }));
    }

    /// Verifies a signed v2 RSI evidence bundle, persists replay watermarks, and issues a
    /// hybrid-signed `SelfImprovementProposal` admission certificate.
    pub fn ingest_and_certify(
        &self,
        req: IngestRsiRequest,
    ) -> Result<IngestRsiResponse, GatewayError> {
        if req.proposer_id.trim().is_empty() || req.new_weights_cid.trim().is_empty() {
            return Err(GatewayError::InvalidRequest(
                "proposer_id e new_weights_cid são obrigatórios".to_string(),
            ));
        }

        // 1. Full v2 NIP-01 BIP-340 + WindingAccumulator + ConvergenceBounds + metadata verification
        let acc = verify_rsi_evidence_bundle_with_policy(
            &req.bundle,
            self.policy.policy_ceiling,
            self.policy.max_grad_norm_fp,
            &self.policy.trusted_pubkeys,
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

        // 2. Inspect weight artifact manifest and deterministically derive ProposalScope.
        //    Caller-supplied `req.scope` is strictly ignored; absent manifests fail closed
        //    to `ProposalScope::ProtectedWeights`.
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

        // 3. Construct canonical scope-bound SelfImprovementProposal bound to final_accumulator_hash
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

        // 3. Transactional SQLite WAL replay protection (event_id, final_accumulator_hash,
        //    UNIQUE(chain_id, proposal_id), monotonic created_at)
        let event_id_hex = nostr_event_id.to_hex();
        let final_acc_hex = final_accumulator_hash.to_hex();
        let proposal_id_hex = proposal.proposal_id.to_hex();
        {
            let mut store = self
                .replay_store
                .lock()
                .map_err(|_| GatewayError::LockPoisoned)?;
            store.check_and_record_gateway_event(
                &event_id_hex,
                &final_acc_hex,
                &publisher_pubkey,
                created_at,
                GATEWAY_CHAIN_ID,
                &proposal_id_hex,
                None,
                issued_at,
            )?;
            self.verified_events
                .store(store.verified_event_count(), Ordering::Release);
        }

        // 4. Issue domain-separated DistributedHybridSignature admission certificate
        let certificate = self.keystore.issue_certificate(
            proposal.proposal_id,
            final_accumulator_hash,
            delta_bundle_digest,
            nostr_event_id,
            derived_scope,
            manifest_digest,
            issued_at,
        )?;

        Ok(IngestRsiResponse {
            proposal,
            certificate,
            certified_scope: derived_scope,
            manifest_digest: manifest_digest.to_hex(),
            final_accumulator_hash: final_acc_hex,
            delta_bundle_digest: delta_bundle_digest.to_hex(),
            bundle_header_digest: bundle_header_digest.to_hex(),
            nostr_event_id: event_id_hex,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::IsolatedGatewayKeystore;

    #[test]
    fn health_and_readiness_do_not_block_while_replay_store_mutex_is_held() {
        let store_path = std::env::temp_dir().join(format!(
            "l4_gateway_lockfree_probe_{}_{}.sqlite",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));

        let service = L4GatewayService::new(
            IsolatedGatewayKeystore::generate("gw-lockfree-test"),
            RsiVerificationPolicy::with_training_defaults(Vec::new()),
            &store_path,
        )
        .unwrap();

        // Hold the replay_store mutex on the current thread; if verified_event_count or
        // check_readiness attempted to lock the mutex, this would deadlock immediately.
        let _guard = service.replay_store.lock().unwrap();
        assert_eq!(service.verified_event_count(), 0);
        assert_eq!(service.check_readiness(), Ok(()));
        drop(_guard);

        let _ = std::fs::remove_file(&store_path);
        let _ = std::fs::remove_file(store_path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(store_path.with_extension("sqlite-shm"));
    }
}

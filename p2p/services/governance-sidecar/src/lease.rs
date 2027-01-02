use crate::gate::{GateAction, GateDecision};
use arkhe_core::{hash_blake3, Digest32};
use arkhe_openclaw::{
    HumanQuorumAttestation, HumanQuorumRegistry, ProposalScope, ProposalVerdict,
    SelfImprovementProposal, DEFAULT_ATTESTATION_MAX_AGE_SECS,
    DEFAULT_ATTESTATION_MAX_FUTURE_SKEW_SECS,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use thiserror::Error;

/// Domain prefix for `GateDecisionLease` signing digests.
/// Shared verbatim with Python `agi_core.infra.sidecar_client`.
pub const GATE_LEASE_DOMAIN: &str = "ARKHE:GOVERNANCE:GATE_LEASE:v1:";

/// Domain prefix for individual human operator quorum signatures.
pub const HUMAN_QUORUM_SIG_DOMAIN: &str = "ARKHE:GOVERNANCE:HUMAN_QUORUM_SIG:v1:";

/// Domain prefix for sidecar-issued `HumanQuorumCertificate` co-signatures.
pub const HUMAN_QUORUM_CERT_DOMAIN: &str = "ARKHE:GOVERNANCE:HUMAN_QUORUM_CERT:v1:";

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum LeaseError {
    #[error("Erro de serialização canônica: {0}")]
    Serialization(String),
    #[error("Chave pública Ed25519 inválida: {0}")]
    InvalidPublicKey(String),
    #[error("Assinatura Ed25519 malformada: {0}")]
    MalformedSignature(String),
    #[error("Assinatura Ed25519 inválida do sidecar ou operador")]
    InvalidSignature,
    #[error("Chave pública do sidecar não confere com a raiz confiável fixada")]
    UntrustedSidecarKey,
    #[error("Lease de governança negado (action={action:?}): {reason}")]
    LeaseDenied { action: GateAction, reason: String },
    #[error("Lease de governança expirado (expires_at={expires_at}, now={now})")]
    LeaseExpired { expires_at: u64, now: u64 },
    #[error(
        "Intervalo de validade do lease inválido (issued_at={issued_at}, expires_at={expires_at})"
    )]
    InvalidLeaseWindow { issued_at: u64, expires_at: u64 },
    #[error("O lease não corresponde ao checkpoint esperado")]
    CheckpointMismatch,
    #[error("Quórum humano obrigatório sob o Invariante I-07: certificado ausente")]
    MissingHumanQuorumCertificate,
    #[error("Proposta protegida não pode ser aprovada apenas por ApprovedByBft sem quórum humano válido")]
    ProtectedUpdateRequiresHumanQuorum,
    #[error("Certificado de quórum humano não corresponde à proposta")]
    QuorumProposalMismatch,
    #[error("Operador humano não registrado: {0}")]
    UnregisteredHumanOperator(String),
    #[error("Assinatura duplicada do operador humano: {0}")]
    DuplicateHumanOperator(String),
    #[error("Quórum humano insuficiente: requer {required}, obtido {actual}")]
    InsufficientHumanQuorum { required: usize, actual: usize },
}

impl crate::P2CanonicalError for LeaseError {
    fn p2_canonical_code(&self) -> crate::P2CanonicalErrorCode {
        match self {
            Self::LeaseExpired { .. } => crate::P2CanonicalErrorCode::RevokedAtUse,
            Self::LeaseDenied { .. }
            | Self::MissingHumanQuorumCertificate
            | Self::ProtectedUpdateRequiresHumanQuorum
            | Self::DuplicateHumanOperator(_) => crate::P2CanonicalErrorCode::BypassAttemptDenied,
            Self::Serialization(_)
            | Self::InvalidPublicKey(_)
            | Self::MalformedSignature(_)
            | Self::InvalidSignature
            | Self::UntrustedSidecarKey
            | Self::InvalidLeaseWindow { .. }
            | Self::CheckpointMismatch
            | Self::QuorumProposalMismatch
            | Self::UnregisteredHumanOperator(_)
            | Self::InsufficientHumanQuorum { .. } => {
                crate::P2CanonicalErrorCode::TargetAuthRejected
            }
        }
    }
}

/// Canonical lexicographically-ordered payload signed by the sidecar for a `GateDecisionLease`.
///
/// Field declaration order MUST remain strictly lexicographical so `serde_json::to_vec`
/// matches Python `json.dumps(..., sort_keys=True, separators=(",", ":"))` byte-for-byte.
#[derive(Serialize)]
struct LeaseSigningPayload<'a> {
    action: &'a str,
    allowed: bool,
    checkpoint_digest: &'a str,
    evidence_hash: &'a str,
    expires_at: u64,
    issued_at: u64,
    lease_id: &'a str,
    ledger_entry_hash: &'a str,
    runtime_id: &'a str,
}

/// Signed commit lease issued by the Rust governance sidecar.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateDecisionLease {
    pub lease_id: String,
    pub runtime_id: String,
    pub checkpoint_digest: String,
    pub evidence_hash: String,
    pub decision: GateDecision,
    pub issued_at: u64,
    pub expires_at: u64,
    pub ledger_entry_hash: String,
    pub sidecar_pubkey_hex: String,
    pub signature_hex: String,
}

impl GateDecisionLease {
    /// Computes the cross-language deterministic BLAKE3 signing digest.
    pub fn signing_digest(&self) -> Result<Digest32, LeaseError> {
        let payload = LeaseSigningPayload {
            action: self.decision.action.as_str(),
            allowed: self.decision.allowed,
            checkpoint_digest: &self.checkpoint_digest,
            evidence_hash: &self.evidence_hash,
            expires_at: self.expires_at,
            issued_at: self.issued_at,
            lease_id: &self.lease_id,
            ledger_entry_hash: &self.ledger_entry_hash,
            runtime_id: &self.runtime_id,
        };
        let canonical =
            serde_json::to_vec(&payload).map_err(|e| LeaseError::Serialization(e.to_string()))?;
        let mut preimage = Vec::with_capacity(GATE_LEASE_DOMAIN.len() + canonical.len());
        preimage.extend_from_slice(GATE_LEASE_DOMAIN.as_bytes());
        preimage.extend_from_slice(&canonical);
        Ok(hash_blake3(&preimage))
    }

    /// Creates and signs a `GateDecisionLease` with the sidecar Ed25519 signing key.
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        lease_id: String,
        runtime_id: String,
        checkpoint_digest: String,
        evidence_hash: String,
        decision: GateDecision,
        issued_at: u64,
        expires_at: u64,
        ledger_entry_hash: String,
        signing_key: &SigningKey,
    ) -> Result<Self, LeaseError> {
        let mut lease = Self {
            lease_id,
            runtime_id,
            checkpoint_digest,
            evidence_hash,
            decision,
            issued_at,
            expires_at,
            ledger_entry_hash,
            sidecar_pubkey_hex: hex::encode(signing_key.verifying_key().to_bytes()),
            signature_hex: String::new(),
        };
        let digest = lease.signing_digest()?;
        let sig = signing_key.sign(digest.as_bytes());
        lease.signature_hex = hex::encode(sig.to_bytes());
        Ok(lease)
    }
}

/// Canonical payload signed by each human operator under Invariant I-07.
#[derive(Serialize)]
struct HumanQuorumVotePayload<'a> {
    eval_verdict_hash: &'a str,
    evidence_hash: &'a str,
    new_weights_cid: &'a str,
    operator_id: &'a str,
    proposal_id: &'a str,
}

/// Ed25519 signature submitted by a human operator approving a `SelfImprovementProposal`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HumanQuorumSignature {
    pub operator_id: String,
    pub signature_hex: String,
}

impl HumanQuorumSignature {
    pub fn signing_digest(
        operator_id: &str,
        proposal: &SelfImprovementProposal,
        evidence_hash: &str,
    ) -> Result<Digest32, LeaseError> {
        let proposal_id_hex = proposal.proposal_id.to_hex();
        let eval_verdict_hex = proposal.eval_verdict_hash.to_hex();
        let payload = HumanQuorumVotePayload {
            eval_verdict_hash: &eval_verdict_hex,
            evidence_hash,
            new_weights_cid: &proposal.new_weights_cid,
            operator_id,
            proposal_id: &proposal_id_hex,
        };
        let canonical =
            serde_json::to_vec(&payload).map_err(|e| LeaseError::Serialization(e.to_string()))?;
        let mut preimage = Vec::with_capacity(HUMAN_QUORUM_SIG_DOMAIN.len() + canonical.len());
        preimage.extend_from_slice(HUMAN_QUORUM_SIG_DOMAIN.as_bytes());
        preimage.extend_from_slice(&canonical);
        Ok(hash_blake3(&preimage))
    }

    pub fn new_signed(
        operator_id: String,
        proposal: &SelfImprovementProposal,
        evidence_hash: &str,
        signing_key: &SigningKey,
    ) -> Result<Self, LeaseError> {
        let digest = Self::signing_digest(&operator_id, proposal, evidence_hash)?;
        let sig = signing_key.sign(digest.as_bytes());
        Ok(Self {
            operator_id,
            signature_hex: hex::encode(sig.to_bytes()),
        })
    }
}

#[derive(Serialize)]
struct HumanQuorumCertPayload<'a> {
    chain_id: &'a str,
    epoch: u64,
    eval_verdict_hash: &'a str,
    evidence_hash: &'a str,
    issued_at: u64,
    ledger_entry_hash: &'a str,
    new_weights_cid: &'a str,
    proposal_id: &'a str,
    quorum_threshold: usize,
    scope: ProposalScope,
    signers: &'a [String],
}

/// Sidecar-verified human quorum certificate binding human Ed25519 attestations
/// to a specific `SelfImprovementProposal`, chain, epoch, scope, and evidence hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HumanQuorumCertificate {
    pub chain_id: String,
    pub epoch: u64,
    pub scope: ProposalScope,
    pub proposal_id: String,
    pub new_weights_cid: String,
    pub eval_verdict_hash: String,
    pub evidence_hash: String,
    pub quorum_threshold: usize,
    pub attestations: Vec<HumanQuorumAttestation>,
    pub issued_at: u64,
    pub ledger_entry_hash: String,
    pub sidecar_pubkey_hex: String,
    pub sidecar_signature_hex: String,
}

impl HumanQuorumCertificate {
    pub fn signing_digest(&self) -> Result<Digest32, LeaseError> {
        let mut signers: Vec<String> = self
            .attestations
            .iter()
            .map(|a| a.signer_id.clone())
            .collect();
        signers.sort();
        let payload = HumanQuorumCertPayload {
            chain_id: &self.chain_id,
            epoch: self.epoch,
            eval_verdict_hash: &self.eval_verdict_hash,
            evidence_hash: &self.evidence_hash,
            issued_at: self.issued_at,
            ledger_entry_hash: &self.ledger_entry_hash,
            new_weights_cid: &self.new_weights_cid,
            proposal_id: &self.proposal_id,
            quorum_threshold: self.quorum_threshold,
            scope: self.scope,
            signers: &signers,
        };
        let canonical =
            serde_json::to_vec(&payload).map_err(|e| LeaseError::Serialization(e.to_string()))?;
        let mut preimage = Vec::with_capacity(HUMAN_QUORUM_CERT_DOMAIN.len() + canonical.len());
        preimage.extend_from_slice(HUMAN_QUORUM_CERT_DOMAIN.as_bytes());
        preimage.extend_from_slice(&canonical);
        Ok(hash_blake3(&preimage))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        chain_id: String,
        epoch: u64,
        proposal: &SelfImprovementProposal,
        evidence_hash: String,
        quorum_threshold: usize,
        attestations: Vec<HumanQuorumAttestation>,
        issued_at: u64,
        ledger_entry_hash: String,
        sidecar_signing_key: &SigningKey,
    ) -> Result<Self, LeaseError> {
        let mut cert = Self {
            chain_id,
            epoch,
            scope: proposal.scope,
            proposal_id: proposal.proposal_id.to_hex(),
            new_weights_cid: proposal.new_weights_cid.clone(),
            eval_verdict_hash: proposal.eval_verdict_hash.to_hex(),
            evidence_hash,
            quorum_threshold,
            attestations,
            issued_at,
            ledger_entry_hash,
            sidecar_pubkey_hex: hex::encode(sidecar_signing_key.verifying_key().to_bytes()),
            sidecar_signature_hex: String::new(),
        };
        let digest = cert.signing_digest()?;
        let sig = sidecar_signing_key.sign(digest.as_bytes());
        cert.sidecar_signature_hex = hex::encode(sig.to_bytes());
        Ok(cert)
    }
}

/// Stateless verifier embedded in Rust services (`hyperspace-node`, `omninode`)
/// to validate sidecar leases and human quorum certificates against pinned trust roots.
#[derive(Clone, Debug)]
pub struct SidecarVerifier {
    sidecar_pubkey: VerifyingKey,
    human_operators: HashMap<String, VerifyingKey>,
    human_quorum_threshold: usize,
    chain_id: String,
    epoch: u64,
}

impl SidecarVerifier {
    pub fn new(
        sidecar_pubkey: VerifyingKey,
        human_operators: HashMap<String, VerifyingKey>,
        human_quorum_threshold: usize,
    ) -> Self {
        Self {
            sidecar_pubkey,
            human_operators,
            human_quorum_threshold,
            chain_id: "arkhe-governance-sidecar".to_string(),
            epoch: 1,
        }
    }

    pub fn with_chain_context(mut self, chain_id: impl Into<String>, epoch: u64) -> Self {
        self.chain_id = chain_id.into();
        self.epoch = epoch;
        self
    }

    pub fn sidecar_pubkey_hex(&self) -> String {
        hex::encode(self.sidecar_pubkey.to_bytes())
    }

    pub fn human_quorum_threshold(&self) -> usize {
        self.human_quorum_threshold
    }

    /// Strictly verifies a `GateDecisionLease` signature, expiry, decision allowance,
    /// and optional checkpoint binding.
    pub fn verify_lease(
        &self,
        lease: &GateDecisionLease,
        expected_checkpoint_digest: Option<&str>,
        now_unix: u64,
    ) -> Result<(), LeaseError> {
        if lease.sidecar_pubkey_hex != self.sidecar_pubkey_hex() {
            return Err(LeaseError::UntrustedSidecarKey);
        }

        verify_ed25519_hex(
            &self.sidecar_pubkey,
            lease.signing_digest()?.as_bytes(),
            &lease.signature_hex,
        )?;

        if lease.expires_at <= lease.issued_at {
            return Err(LeaseError::InvalidLeaseWindow {
                issued_at: lease.issued_at,
                expires_at: lease.expires_at,
            });
        }
        if now_unix > lease.expires_at {
            return Err(LeaseError::LeaseExpired {
                expires_at: lease.expires_at,
                now: now_unix,
            });
        }
        if !lease.decision.allowed || lease.decision.action != GateAction::Continue {
            return Err(LeaseError::LeaseDenied {
                action: lease.decision.action,
                reason: lease.decision.reason.clone(),
            });
        }
        if let Some(expected) = expected_checkpoint_digest {
            if lease.checkpoint_digest != expected {
                return Err(LeaseError::CheckpointMismatch);
            }
        }
        Ok(())
    }

    /// Verifies a sidecar-issued `HumanQuorumCertificate` and all embedded human Ed25519
    /// attestations via `GovernanceExecutionGate` invariants.
    pub fn verify_human_quorum_certificate(
        &self,
        proposal: &SelfImprovementProposal,
        cert: &HumanQuorumCertificate,
        now_unix: u64,
    ) -> Result<(), LeaseError> {
        if !proposal.verify_id() {
            return Err(LeaseError::QuorumProposalMismatch);
        }
        if cert.sidecar_pubkey_hex != self.sidecar_pubkey_hex() {
            return Err(LeaseError::UntrustedSidecarKey);
        }
        if cert.proposal_id != proposal.proposal_id.to_hex()
            || cert.new_weights_cid != proposal.new_weights_cid
            || cert.eval_verdict_hash != proposal.eval_verdict_hash.to_hex()
            || cert.scope != proposal.scope
            || cert.chain_id != self.chain_id
            || cert.epoch != self.epoch
        {
            return Err(LeaseError::QuorumProposalMismatch);
        }

        // Verify sidecar co-signature first
        verify_ed25519_hex(
            &self.sidecar_pubkey,
            cert.signing_digest()?.as_bytes(),
            &cert.sidecar_signature_hex,
        )?;

        // Rejeita chaves duplicadas e verifica cada atestado contra as chaves fixadas e o registro canônico
        let registry = HumanQuorumRegistry::new(
            self.chain_id.clone(),
            self.epoch,
            self.human_operators.clone(),
            self.human_quorum_threshold,
        )
        .map_err(|e| LeaseError::InvalidPublicKey(e.to_string()))?;

        let required = registry.threshold();
        let mut seen_operators = HashSet::new();
        for att in &cert.attestations {
            if !seen_operators.insert(att.signer_id.clone()) {
                return Err(LeaseError::DuplicateHumanOperator(att.signer_id.clone()));
            }
            let operator_key = self
                .human_operators
                .get(&att.signer_id)
                .ok_or_else(|| LeaseError::UnregisteredHumanOperator(att.signer_id.clone()))?;
            if att.chain_id != self.chain_id
                || att.epoch != self.epoch
                || att.scope != proposal.scope
                || att.proposal_id != proposal.proposal_id
                || att.eval_verdict_hash != proposal.eval_verdict_hash
                || !att.approved
            {
                return Err(LeaseError::QuorumProposalMismatch);
            }
            if att.signed_at > now_unix.saturating_add(DEFAULT_ATTESTATION_MAX_FUTURE_SKEW_SECS)
                || now_unix.saturating_sub(att.signed_at) > DEFAULT_ATTESTATION_MAX_AGE_SECS
            {
                return Err(LeaseError::LeaseExpired {
                    expires_at: att
                        .signed_at
                        .saturating_add(DEFAULT_ATTESTATION_MAX_AGE_SECS),
                    now: now_unix,
                });
            }
            if att.signature.len() != 64 {
                return Err(LeaseError::MalformedSignature(format!(
                    "esperado 64 bytes, obtido {}",
                    att.signature.len()
                )));
            }
            let mut sig_bytes = [0u8; 64];
            sig_bytes.copy_from_slice(&att.signature);
            let signature = Signature::from_bytes(&sig_bytes);
            let digest = att
                .signing_digest()
                .map_err(|e| LeaseError::Serialization(e.to_string()))?;
            operator_key
                .verify_strict(digest.as_bytes(), &signature)
                .map_err(|_| LeaseError::InvalidSignature)?;
        }

        if seen_operators.len() < required {
            return Err(LeaseError::InsufficientHumanQuorum {
                required,
                actual: seen_operators.len(),
            });
        }

        Ok(())
    }

    /// Enforces lease + human quorum rules for a proposal update in `hyperspace-node` / `omninode`.
    ///
    /// - Always verifies `proposal.verify_id()` and a valid, non-expired, `allowed == true` sidecar lease.
    /// - Rejects `ProposalVerdict::Pending` and `ProposalVerdict::Rejected`.
    /// - Derives protected scope strictly from `proposal.scope.requires_human_quorum()`.
    pub fn verify_proposal_commit(
        &self,
        proposal: &SelfImprovementProposal,
        verdict: &ProposalVerdict,
        lease: &GateDecisionLease,
        human_quorum_cert: Option<&HumanQuorumCertificate>,
        now_unix: u64,
    ) -> Result<(), LeaseError> {
        if !proposal.verify_id() {
            return Err(LeaseError::QuorumProposalMismatch);
        }
        self.verify_lease(lease, Some(&proposal.proposal_id.to_hex()), now_unix)?;

        match verdict {
            ProposalVerdict::Pending => {
                return Err(LeaseError::LeaseDenied {
                    action: GateAction::Halt,
                    reason: "Proposta ainda pendente de consenso.".to_string(),
                });
            }
            ProposalVerdict::Rejected => {
                return Err(LeaseError::LeaseDenied {
                    action: GateAction::Halt,
                    reason: "Proposta rejeitada pela governança.".to_string(),
                });
            }
            ProposalVerdict::RequiresHumanQuorum => {
                let cert = human_quorum_cert.ok_or(LeaseError::MissingHumanQuorumCertificate)?;
                self.verify_human_quorum_certificate(proposal, cert, now_unix)?;
            }
            ProposalVerdict::ApprovedByBft => {
                if proposal.scope.requires_human_quorum() {
                    let cert =
                        human_quorum_cert.ok_or(LeaseError::ProtectedUpdateRequiresHumanQuorum)?;
                    self.verify_human_quorum_certificate(proposal, cert, now_unix)?;
                }
            }
        }

        Ok(())
    }
}

pub fn verify_ed25519_hex(
    verifying_key: &VerifyingKey,
    message: &[u8],
    signature_hex: &str,
) -> Result<(), LeaseError> {
    let raw =
        hex::decode(signature_hex).map_err(|e| LeaseError::MalformedSignature(e.to_string()))?;
    if raw.len() != 64 {
        return Err(LeaseError::MalformedSignature(format!(
            "esperado 64 bytes, obtido {}",
            raw.len()
        )));
    }
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(&raw);
    let signature = Signature::from_bytes(&sig_bytes);
    verifying_key
        .verify_strict(message, &signature)
        .map_err(|_| LeaseError::InvalidSignature)
}

pub fn verifying_key_from_hex(hex_str: &str) -> Result<VerifyingKey, LeaseError> {
    let raw = hex::decode(hex_str).map_err(|e| LeaseError::InvalidPublicKey(e.to_string()))?;
    if raw.len() != 32 {
        return Err(LeaseError::InvalidPublicKey(format!(
            "esperado 32 bytes, obtido {}",
            raw.len()
        )));
    }
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&raw);
    VerifyingKey::from_bytes(&bytes).map_err(|e| LeaseError::InvalidPublicKey(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gate_decision_lease_and_decision_deny_unknown_fields() {
        let sk = SigningKey::from_bytes(&[0x42; 32]);
        let decision = GateDecision {
            allowed: true,
            action: GateAction::Continue,
            reason: "aprovado".to_string(),
            interrupt_signal: None,
            verdict: None,
            evidence_accumulator_hash: None,
            evaluator_receipt_hash: None,
            benchmark_suite_digest: None,
            error: None,
        };
        let lease = GateDecisionLease::new_signed(
            "lease-1".to_string(),
            "runtime-1".to_string(),
            "a".repeat(64),
            "b".repeat(64),
            decision.clone(),
            1_700_000_000,
            1_700_000_300,
            "c".repeat(64),
            &sk,
        )
        .unwrap();

        let mut decision_val = serde_json::to_value(&decision).unwrap();
        decision_val
            .as_object_mut()
            .unwrap()
            .insert("unknown_decision_field".to_string(), serde_json::json!(1));
        assert!(serde_json::from_value::<GateDecision>(decision_val).is_err());

        let mut lease_val = serde_json::to_value(&lease).unwrap();
        lease_val
            .as_object_mut()
            .unwrap()
            .insert("unknown_lease_field".to_string(), serde_json::json!(true));
        assert!(serde_json::from_value::<GateDecisionLease>(lease_val).is_err());
    }

    #[test]
    fn test_human_quorum_structs_deny_unknown_fields() {
        let sig = HumanQuorumSignature {
            operator_id: "operador-1".to_string(),
            signature_hex: "aa".repeat(64),
        };
        let mut sig_val = serde_json::to_value(&sig).unwrap();
        sig_val
            .as_object_mut()
            .unwrap()
            .insert("unknown_sig_field".to_string(), serde_json::json!(1));
        assert!(
            serde_json::from_value::<HumanQuorumSignature>(sig_val).is_err(),
            "HumanQuorumSignature deve rejeitar campos desconhecidos"
        );

        let cert = HumanQuorumCertificate {
            chain_id: "arkhe-devnet-1".to_string(),
            epoch: 7,
            scope: ProposalScope::ProtectedWeights,
            proposal_id: "11".repeat(32),
            new_weights_cid: "bafy-test".to_string(),
            eval_verdict_hash: "22".repeat(32),
            evidence_hash: "33".repeat(32),
            quorum_threshold: 2,
            attestations: Vec::new(),
            issued_at: 1_700_000_000,
            ledger_entry_hash: "44".repeat(32),
            sidecar_pubkey_hex: "55".repeat(32),
            sidecar_signature_hex: "66".repeat(64),
        };
        let mut cert_val = serde_json::to_value(&cert).unwrap();
        cert_val
            .as_object_mut()
            .unwrap()
            .insert("unknown_cert_field".to_string(), serde_json::json!(true));
        assert!(
            serde_json::from_value::<HumanQuorumCertificate>(cert_val).is_err(),
            "HumanQuorumCertificate deve rejeitar campos desconhecidos"
        );
    }
}

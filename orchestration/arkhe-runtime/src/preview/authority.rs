//! External bridge verdict admission. Native HSM/TEE/Sigstore chains are verified
//! by the designated external bridge, never by trusting self-declared origin labels.
use super::{executor::read_json, PreviewSpec};
use arkhe_core::{
    canonical::encode_value,
    evidence::{EvidenceEnvelope, EvidenceReader},
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use arkhe_governance::{EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    AuthorizationDecision, ContainmentGate, SignedDomainEvidenceBundle, SignedHostTelemetryBundle,
};
use async_trait::async_trait;
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExternalIdentity {
    pub source: String,
    pub issuer: String,
    pub subject: String,
    pub measurement: Option<Digest32>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityAgiMetrics {
    pub prev_safety_e6: u64,
    pub prev_utility_e6: u64,
    pub prev_capability_e6: u64,
    pub prev_violations: u64,
    pub next_safety_e6: u64,
    pub next_utility_e6: u64,
    pub next_capability_e6: u64,
    pub next_violations: u64,
}

impl AuthorityAgiMetrics {
    pub fn to_kernel(&self) -> arkhe_kernel::AgiAuthorizationMetrics {
        arkhe_kernel::AgiAuthorizationMetrics {
            transition: arkhe_agi_lean_bridge::AgiTransitionMetrics {
                prev: arkhe_agi_lean_bridge::AgiStateMetrics {
                    safety_e6: self.prev_safety_e6,
                    utility_e6: self.prev_utility_e6,
                    capability_e6: self.prev_capability_e6,
                },
                prev_violations: self.prev_violations,
                next: arkhe_agi_lean_bridge::AgiStateMetrics {
                    safety_e6: self.next_safety_e6,
                    utility_e6: self.next_utility_e6,
                    capability_e6: self.next_capability_e6,
                },
                next_violations: self.next_violations,
            },
            perturbed: None,
            rsi_step_delta: None,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityPolicy {
    pub root_key: [u8; 32],
    pub expected: ExternalIdentity,
    pub admission_file: PathBuf,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityAdmission {
    pub version: u16,
    pub identity: ExternalIdentity,
    pub qualification_key: [u8; 32],
    pub evidence_digest: Digest32,
    pub issued_at: i64,
    pub expires_at: i64,
    /// Coerência constitucional `Φ_C` declarada pela autoridade externa (banda Gap-1 `0.577350 < Φ_C <= 0.999900`).
    pub phi_c: f64,
    /// Efeito constitucional não-predatório da Camada 0 declarado para `INV-ARKHE-17` (ex.: `prepare_release`).
    pub declared_effect: String,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry_attestation: Option<SignedHostTelemetryBundle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_evidence: Option<SignedDomainEvidenceBundle>,
}
impl AuthorityAdmission {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut v = serde_json::to_value(self).expect("authority projection");
        let obj = v.as_object_mut().unwrap();
        obj.remove("signature");
        obj.remove("telemetry_attestation");
        obj.remove("domain_evidence");
        // AKG-CBOR-v1 (`encode_value`) aceita apenas inteiros; codificamos os bits IEEE-754
        // canônicos de `phi_c` como `u64` para vinculação determinística sob Ed25519.
        obj.insert(
            "phi_c".into(),
            serde_json::Value::from(self.phi_c.to_bits()),
        );
        let mut b = b"AKG:RUNTIME:EXTERNAL-AUTHORITY:v1\0".to_vec();
        b.extend(encode_value(&v));
        b
    }
    pub fn verify(&self, p: &AuthorityPolicy, key: [u8; 32], now: i64) -> Result<(), String> {
        if self.version != 1
            || self.identity != p.expected
            || self.qualification_key != key
            || p.root_key == key
            || self.evidence_digest == Digest32::ZERO
            || self.issued_at < 0
            || self.issued_at > now
            || self.expires_at <= now
            || self.expires_at.saturating_sub(self.issued_at) > 86400
            || p.expected.issuer.trim().is_empty()
            || p.expected.subject.trim().is_empty()
            || !matches!(
                p.expected.source.as_str(),
                "HSM_KMS" | "TEE" | "COSIGN_SIGSTORE"
            )
            || (p.expected.source == "TEE"
                && p.expected.measurement.is_none_or(|v| v == Digest32::ZERO))
            || (p.expected.source == "COSIGN_SIGSTORE"
                && p.expected.issuer != "https://token.actions.githubusercontent.com")
        {
            return Err("external authority identity, time or provenance binding rejected".into());
        }
        super::verify_signature(&p.root_key, &self.signing_bytes(), &self.signature)
    }
}
struct Policy {
    target: Digest32,
    parameters: Digest32,
}
impl PolicyResolver for Policy {
    fn resolve(&self, i: &WorkIntent, _: &PolicyBinding) -> PolicyVerdict {
        if i.intent_type == WorkIntentType::ReleaseSoftware
            && i.target == self.target
            && i.parameters_digest == self.parameters
        {
            PolicyVerdict::Allow
        } else {
            PolicyVerdict::Deny("external authority admission only".into())
        }
    }
    fn required_worker_evidence(
        &self,
        _: &WorkIntent,
        _: &PolicyBinding,
    ) -> Option<EvidenceKindRequirement> {
        Some(EvidenceKindRequirement {
            allowed_modules: vec!["external-runtime-authority-bridge".into()],
            allowed_operations: vec![CognitiveOperation::Decide],
        })
    }
}
struct Reader(EvidenceEnvelope);
#[async_trait]
impl EvidenceReader for Reader {
    async fn get(&self, h: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        Ok((h == self.0.record_hash).then(|| self.0.clone()))
    }
}
/// Calcula deterministicamente a `WorkIntent` e o `WorkerExecutionRecord` vinculados
/// a uma admissão de autoridade externa — incluindo o contrato de sinais constitucionais
/// `INV-ARKHE-17` (`phi_c` na banda Gap-1 e `declared_effect` não-predatório da Camada 0)
/// assinados em [`AuthorityAdmission`] — para fins de assinatura do pacote de telemetria
/// e avaliação em [`admit`].
pub fn build_authority_intent(
    a: &AuthorityAdmission,
    key: [u8; 32],
    spec: &PreviewSpec,
    now: i64,
) -> (WorkIntent, WorkerExecutionRecord, Digest32, Digest32) {
    let target = Digest32::blake3(b"AKG:RUNTIME:QUALIFIER-KEY:v1\0", &key);
    let parameters = Digest32::blake3(
        b"AKG:RUNTIME:AUTHORITY-BINDING:v1\0",
        &encode_value(
            &serde_json::json!({"admission":hex::encode(a.signing_bytes()),"tenant":spec.tenant,"profile":spec.runtime_profile,"image":spec.image}),
        ),
    );
    let worker = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Decide),
        module_id: "external-runtime-authority-bridge".into(),
        module_version: "1".into(),
        input_digest: a.evidence_digest,
        output_digest: parameters,
        evidence_refs: vec![a.evidence_digest],
        confidence_bps: Some(10_000),
        uncertainty_note: None,
        execution_id: parameters.to_hex(),
        formal_invariant_proof: None,
    };
    let mut intent = WorkIntent {
        requested_by: a.identity.subject.clone(),
        intent_type: WorkIntentType::ReleaseSoftware,
        target,
        parameters_digest: parameters,
        context: vec![
            ContextEntry {
                kind: ContextKind::SourceReport,
                hash: a.evidence_digest,
            },
            ContextEntry {
                kind: ContextKind::AnalysisRecord,
                hash: worker.digest(),
            },
        ],
        context_refs: vec![],
        request_identity: RequestIdentity::new(&parameters.0),
        claimed_created_at: now,
    };
    arkhe_kernel::attach_constitutional_signals(&mut intent, a.phi_c, &a.declared_effect);
    (intent, worker, target, parameters)
}

pub async fn admit(
    policy: &AuthorityPolicy,
    key: [u8; 32],
    spec: &PreviewSpec,
    now: i64,
) -> Result<Digest32, String> {
    let a: AuthorityAdmission = read_json(&policy.admission_file)?;
    a.verify(policy, key, now)?;
    let attestation = a.telemetry_attestation.as_ref().ok_or_else(|| {
        "missing host-signed telemetry attestation for external authority admission".to_string()
    })?;
    let domain_evidence = a.domain_evidence.as_ref().ok_or_else(|| {
        "missing signed domain evidence bundle for external authority admission".to_string()
    })?;
    let verifying_key = VerifyingKey::from_bytes(&policy.root_key)
        .map_err(|_| "invalid Ed25519 root key for host telemetry verification".to_string())?;
    // Only a successfully authenticated external verdict reaches this private gate policy.
    let (intent, worker, target, parameters) = build_authority_intent(&a, key, spec, now);
    let reader = Reader(EvidenceEnvelope {
        record_hash: worker.digest(),
        kind: "WorkerExecutionRecord".into(),
        subject: a.evidence_digest,
        payload_digest: worker.digest(),
        policy_digest: Some(parameters),
        causal_parents: vec![a.evidence_digest],
    });
    let binding = PolicyBinding {
        policy_id: "external-runtime-authority/v1".into(),
        version: 1,
        policy_digest: parameters,
    };
    let cap_expires = u64::try_from(now).unwrap_or(0).saturating_add(1);
    match ContainmentGate::with_capability_gate(
        Policy { target, parameters },
        arkhe_gate::Gate {
            capabilities: vec![arkhe_kernel::capability_for_intent(
                &intent,
                &binding,
                cap_expires,
            )],
        },
        arkhe_kernel::kill_switch_model::EStopState::Nominal,
    )
    .with_constitutional_enforcer(arkhe_kernel::strict_constitutional_enforcer())
    .with_safety_plane_client(std::sync::Arc::new(
        arkhe_kernel::UnixSocketSafetyPlaneClient::from_env(),
    ))
    .with_telemetry_verifying_key(verifying_key)
    .with_domain_evidence_verifying_key(verifying_key)
    .authorize_admitted_with_host_telemetry_domain_evidence_and_receipt(
        &intent,
        &worker,
        &binding,
        &reader,
        attestation,
        domain_evidence,
    )
    .await
    {
        Ok(receipt) => Ok(receipt.authorization_ref),
        Err(AuthorizationDecision::Allow { authorization_ref }) => Ok(authorization_ref),
        Err(AuthorizationDecision::Reject { reason }) => Err(reason),
    }
}

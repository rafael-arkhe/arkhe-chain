//! Protocolo de framing binário de 4 bytes (big-endian) compatível com `arkhe-jules-daemon`
//! e `arkhe-jules-safety-sidecar`, incluindo assinatura Ed25519 de `SafetyRejectionReceipt`.

use blake3::Hasher;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Limite máximo de quadro IPC compatível com `arkhe-jules-core::MAX_IPC_FRAME_BYTES`.
pub const MAX_IPC_FRAME_BYTES: usize = 64 * 1024;

/// Separador de domínio canônico de `WorkIntent::operation_id` em `arkhe-jules-core`.
pub const OPERATION_DOMAIN: &str = "ARKHE/JULES/OPERATION/v1";

/// Separador de domínio canônico de `SafetyClearance` em `arkhe-jules-kernel`.
pub const SAFETY_CLEARANCE_DOMAIN: &str = "ARKHE/JULES/SAFETY_CLEARANCE/v1";

/// Separador de domínio canônico de `SafetyRejectionReceipt` em `arkhe-jules-kernel`.
pub const SAFETY_REJECTION_DOMAIN: &str = "ARKHE/JULES/SAFETY_REJECTION/v1";

#[derive(Debug, Error)]
pub enum WireError {
    #[error("erro de I/O no quadro IPC: {0}")]
    Io(#[from] std::io::Error),
    #[error("erro de serialização JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("tempo limite excedido no IPC do sidecar")]
    Timeout,
    #[error("tamanho de quadro IPC inválido: {0}")]
    InvalidFrame(usize),
    #[error("erro de codificação CBOR canônica: {0}")]
    Cbor(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ContentHash(pub [u8; 32]);

impl ContentHash {
    pub const ZERO: Self = Self([0u8; 32]);

    pub fn hash(data: &[u8]) -> Self {
        Self(*blake3::hash(data).as_bytes())
    }

    pub fn domain(domain: &str, parts: &[&[u8]]) -> Self {
        let mut hasher = Hasher::new();
        hasher.update(&(domain.len() as u64).to_be_bytes());
        hasher.update(domain.as_bytes());
        for p in parts {
            hasher.update(&(p.len() as u64).to_be_bytes());
            hasher.update(p);
        }
        Self(*hasher.finalize().as_bytes())
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Did(pub String);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RequestIdentity(pub ContentHash);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Timestamp(pub i64);

impl Timestamp {
    pub fn now() -> Self {
        Self(chrono::Utc::now().timestamp())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkIntentType {
    TriageReport,
    RegisterAgent,
    MergeToProtectedBranch,
    RunJulesSession,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContextKind {
    SourceReport,
    AnalysisRecord,
    Policy,
    Named(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextEntry {
    pub kind: ContextKind,
    pub hash: ContentHash,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JulesWorkIntent {
    pub requested_by: Did,
    pub intent_type: WorkIntentType,
    pub target: ContentHash,
    pub parameters: Vec<u8>,
    pub context: Vec<ContextEntry>,
    pub request_identity: RequestIdentity,
    pub created_at: Timestamp,
}

impl JulesWorkIntent {
    /// OperationId = H(Domain || Type || Target || RequestIdentity) — sem `parameters`.
    pub fn operation_id(&self) -> ContentHash {
        let type_bytes = serde_json::to_vec(&self.intent_type).expect("serialize WorkIntentType");
        ContentHash::domain(
            OPERATION_DOMAIN,
            &[
                &type_bytes,
                self.target.as_bytes(),
                self.request_identity.0.as_bytes(),
            ],
        )
    }

    pub fn parameters_digest(&self) -> ContentHash {
        ContentHash::hash(&self.parameters)
    }

    pub fn action_label(&self) -> &'static str {
        match self.intent_type {
            WorkIntentType::TriageReport => "triage_report",
            WorkIntentType::RegisterAgent => "register_agent",
            WorkIntentType::MergeToProtectedBranch => "merge_to_protected_branch",
            WorkIntentType::RunJulesSession => "run_jules_session",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarEvalRequest {
    pub intent: JulesWorkIntent,
    pub policy_digest: ContentHash,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyClearance {
    pub operation_id: ContentHash,
    pub parameters_digest: ContentHash,
    pub policy_digest: ContentHash,
    pub model_weights_hash: ContentHash,
    pub issued_at: Timestamp,
    pub expires_at: Timestamp,
    pub signer_key_id: String,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyRejectionReceipt {
    pub operation_id: ContentHash,
    pub parameters_digest: ContentHash,
    pub policy_digest: ContentHash,
    pub model_weights_hash: ContentHash,
    pub reason: String,
    pub risk_score_bps: u32,
    pub issued_at: Timestamp,
    pub signer_key_id: String,
    pub signature: Vec<u8>,
}

#[derive(Serialize)]
struct UnsignedSafetyRejection<'a> {
    operation_id: &'a ContentHash,
    parameters_digest: &'a ContentHash,
    policy_digest: &'a ContentHash,
    model_weights_hash: &'a ContentHash,
    reason: &'a str,
    risk_score_bps: u32,
    issued_at: Timestamp,
    signer_key_id: &'a str,
}

fn sort_json_keys(v: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match v {
        Value::Object(map) => {
            let bt: BTreeMap<String, Value> = map
                .iter()
                .map(|(k, val)| (k.clone(), sort_json_keys(val)))
                .collect();
            Value::Object(bt.into_iter().collect())
        }
        Value::Array(arr) => Value::Array(arr.iter().map(sort_json_keys).collect()),
        other => other.clone(),
    }
}

fn canonical_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, WireError> {
    let val = serde_json::to_value(value)?;
    let sorted = sort_json_keys(&val);
    let mut buf = Vec::new();
    ciborium::ser::into_writer(&sorted, &mut buf).map_err(|e| WireError::Cbor(e.to_string()))?;
    Ok(buf)
}

impl SafetyRejectionReceipt {
    /// Calcula o payload canônico idêntico ao de `arkhe-jules-kernel::SafetyRejectionReceipt`.
    pub fn signing_payload(&self) -> Result<ContentHash, WireError> {
        let unsigned = UnsignedSafetyRejection {
            operation_id: &self.operation_id,
            parameters_digest: &self.parameters_digest,
            policy_digest: &self.policy_digest,
            model_weights_hash: &self.model_weights_hash,
            reason: &self.reason,
            risk_score_bps: self.risk_score_bps,
            issued_at: self.issued_at,
            signer_key_id: &self.signer_key_id,
        };
        let bytes = canonical_cbor(&unsigned)?;
        Ok(ContentHash::domain(SAFETY_REJECTION_DOMAIN, &[&bytes]))
    }

    /// Verifica a assinatura Ed25519 do recibo de rejeição contra `verifying_key`.
    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), String> {
        let payload = self
            .signing_payload()
            .map_err(|e| format!("falha ao calcular payload canônico: {e}"))?;
        let sig_bytes: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| "comprimento inválido de assinatura Ed25519".to_string())?;
        let signature = Signature::from_bytes(&sig_bytes);
        verifying_key
            .verify(payload.as_bytes(), &signature)
            .map_err(|e| format!("assinatura Ed25519 inválida: {e}"))
    }
}

/// Constrói e assina em Ed25519 um [`SafetyRejectionReceipt`] compatível com `arkhe-jules`.
pub fn sign_rejection_receipt(
    signing_key: &SigningKey,
    signer_key_id: &str,
    model_weights_hash: ContentHash,
    req: &SidecarEvalRequest,
    reason: impl Into<String>,
    risk_score_bps: u32,
) -> SafetyRejectionReceipt {
    let mut receipt = SafetyRejectionReceipt {
        operation_id: req.intent.operation_id(),
        parameters_digest: req.intent.parameters_digest(),
        policy_digest: req.policy_digest,
        model_weights_hash,
        reason: reason.into(),
        risk_score_bps,
        issued_at: Timestamp::now(),
        signer_key_id: signer_key_id.to_string(),
        signature: Vec::new(),
    };
    let payload = receipt
        .signing_payload()
        .expect("payload canônico de SafetyRejectionReceipt");
    receipt.signature = signing_key.sign(payload.as_bytes()).to_bytes().to_vec();
    receipt
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum SidecarEvalResponse {
    Cleared(SafetyClearance),
    Rejected(SafetyRejectionReceipt),
}

pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Vec<u8>, WireError> {
    let mut len_buf = [0u8; 4];
    tokio::time::timeout(timeout, reader.read_exact(&mut len_buf))
        .await
        .map_err(|_| WireError::Timeout)??;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > max_bytes {
        return Err(WireError::InvalidFrame(len));
    }
    let mut payload = vec![0u8; len];
    tokio::time::timeout(timeout, reader.read_exact(&mut payload))
        .await
        .map_err(|_| WireError::Timeout)??;
    Ok(payload)
}

pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
    max_bytes: usize,
    timeout: Duration,
) -> Result<(), WireError> {
    if payload.is_empty() || payload.len() > max_bytes {
        return Err(WireError::InvalidFrame(payload.len()));
    }
    let len = u32::try_from(payload.len()).map_err(|_| WireError::InvalidFrame(payload.len()))?;
    tokio::time::timeout(timeout, async {
        writer.write_all(&len.to_be_bytes()).await?;
        writer.write_all(payload).await?;
        writer.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| WireError::Timeout)??;
    Ok(())
}

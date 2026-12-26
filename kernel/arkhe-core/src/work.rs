use crate::Digest32;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum WorkIntentType {
    Publish,
    ApproveExpense,
    Hire,
    Fire,
    SignContract,
    ReleaseSoftware,
    DraftDocument,
    QueryKnowledgeBase,
    Simulate,
    TriageReport,
    AgentRegistration,
    CommunityJoin,
    CommunityPost,
    /// Implement one spec task (arkhe-sdd). Protected: classified by the kernel default.
    Implement,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkIntent {
    pub requested_by: String,
    pub intent_type: WorkIntentType,
    pub target: Digest32,
    pub parameters_digest: Digest32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context: Vec<ContextEntry>,
    pub context_refs: Vec<Digest32>,
    pub request_identity: RequestIdentity,
    pub claimed_created_at: i64,
}

impl WorkIntent {
    pub fn digest(&self) -> Digest32 {
        crate::CanonicalEncode::object_digest(self)
    }

    /// v2 identity excludes parameters. The journal binds parameters_digest separately
    /// and rejects changed parameters for the same caller nonce/type/target.
    pub fn operation_id(&self) -> Digest32 {
        let bytes = crate::canonical::encode_value(&serde_json::json!({
            "intent_type": self.intent_type, "target": self.target,
            "request_identity": self.request_identity
        }));
        Digest32::blake3(b"AKG:OPERATION:v2\0", &bytes)
    }

    pub fn analysis_record(&self) -> Result<Digest32, &'static str> {
        let mut entries = self
            .context
            .iter()
            .filter(|e| e.kind == ContextKind::AnalysisRecord);
        let hash = entries.next().ok_or("missing analysis evidence")?.hash;
        if entries.next().is_some() {
            return Err("ambiguous analysis evidence");
        }
        Ok(hash)
    }

    /// Vincula de forma imutável um [`crate::SessionIdentityBinding`] ao contexto do [`WorkIntent`].
    pub fn bind_session_identity(
        &mut self,
        binding: &crate::workload_identity::SessionIdentityBinding,
    ) -> Result<(), crate::workload_identity::WorkloadIdentityError> {
        binding.validate()?;
        let digest = binding.binding_digest();
        let existing: Vec<Digest32> = self
            .context
            .iter()
            .filter(|e| e.kind == ContextKind::SessionIdentity)
            .map(|e| e.hash)
            .collect();
        if let Some(&first) = existing.first() {
            if existing.len() > 1 || first != digest {
                return Err(
                    crate::workload_identity::WorkloadIdentityError::SessionIdentityMismatch {
                        expected: digest,
                        found: first,
                    },
                );
            }
            return Ok(());
        }
        self.context.push(ContextEntry {
            kind: ContextKind::SessionIdentity,
            hash: digest,
        });
        Ok(())
    }

    /// Extrai o digest único de [`ContextKind::SessionIdentity`], se presente no contexto.
    pub fn session_identity_digest(&self) -> Result<Option<Digest32>, &'static str> {
        let mut entries = self
            .context
            .iter()
            .filter(|e| e.kind == ContextKind::SessionIdentity);
        let Some(first) = entries.next() else {
            return Ok(None);
        };
        if entries.next().is_some() {
            return Err("ambiguous session identity binding");
        }
        Ok(Some(first.hash))
    }

    /// Verifica em modo fail-closed se o [`WorkIntent`] carrega exatamente o vínculo informado.
    pub fn verify_session_identity(
        &self,
        binding: &crate::workload_identity::SessionIdentityBinding,
    ) -> Result<(), crate::workload_identity::WorkloadIdentityError> {
        binding.validate()?;
        let expected = binding.binding_digest();
        match self.session_identity_digest() {
            Ok(Some(found)) if found == expected => Ok(()),
            Ok(Some(found)) => Err(
                crate::workload_identity::WorkloadIdentityError::SessionIdentityMismatch {
                    expected,
                    found,
                },
            ),
            Ok(None) | Err(_) => {
                Err(crate::workload_identity::WorkloadIdentityError::MissingSessionIdentityBinding)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RequestIdentity(pub Digest32);
impl RequestIdentity {
    /// Caller supplies one key per logical request and reuses it for retries.
    pub fn new(key: &[u8]) -> Self {
        Self(Digest32::blake3(b"AKG:REQUEST:v1\0", key))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContextKind {
    ReviewDecision,
    HumanReview,
    AuthToken,
    HumanityProof,
    ContentProvenance,
    ProgramScope,
    SeverityClassification,
    ClassificationPolicy,
    SourceReport,
    AnalysisRecord,
    Policy,
    SessionIdentity,
    Named(String),
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextEntry {
    pub kind: ContextKind,
    pub hash: Digest32,
}

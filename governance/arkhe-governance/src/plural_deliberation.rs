//! Schema canônico de atestado de deliberação plural (`P-04`) e requisitos
//! de governança para contratos de licenciamento de Data Coalitions (`P-06`).
//!
//! O digest canônico (`attestation_digest`) utiliza `keccak256(abi.encode(...))`
//! idêntico a `arkhe-reputation` (em `rafael-arkhe/arkhe`) e ao verificador
//! on-chain `DataCoalitionTreasury.sol` (`IPluralDeliberationVerifier`).

use crate::{policy_bundle::TrustStore, PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_core::{
    work::{WorkIntent, WorkIntentType},
    Digest32,
};
use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use std::collections::BTreeMap;
use std::fmt;

/// Versão canônica do schema de atestado de deliberação plural (`P-04`).
pub const PLURAL_DELIBERATION_SCHEMA_VERSION: &str = "arkhe.p04.plural_deliberation.v2";

/// Domínio de separação canônico compartilhado entre Rust e Solidity.
pub const PLURAL_DELIBERATION_DOMAIN_TAG: &[u8] = b"ARKHE:P04:PLURAL_DELIBERATION:v2";

/// Domínio de separação canônico para derivação determinística de `proposal_id`
/// a partir de `parameters_digest` e `proposal_salt`.
pub const PROPOSAL_PREIMAGE_DOMAIN_TAG: &[u8] = b"ARKHE:P06:DATA_COALITION_PROPOSAL:v1";

/// Domínio de separação aplicado antes da assinatura Ed25519 do atestado.
pub const PLURAL_DELIBERATION_ED25519_DOMAIN: &[u8] = b"ARKHE:P04:ED25519:v1:";

/// Escala máxima em pontos-base inteiros (`10_000 bps = 100,00%`).
pub const BPS_SCALE: u16 = 10_000;

/// Bridging score mínimo padrão estilo Polis (`60,00%`).
pub const DEFAULT_MIN_BRIDGING_SCORE_BPS: u16 = 6_000;

/// Quantidade mínima padrão de grupos/clusters divergentes (`>= 2`).
pub const DEFAULT_MIN_GROUP_COUNT: u16 = 2;

/// Apoio mínimo padrão no grupo mais resistente (`50,00%`).
pub const DEFAULT_MIN_GROUP_SUPPORT_BPS: u16 = 5_000;

/// Atestado criptográfico canônico de deliberação plural (`P-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluralDeliberationAttestation {
    pub schema_version: String,
    pub proposal_id: [u8; 32],
    pub policy_digest: [u8; 32],
    pub execution_digest: [u8; 32],
    pub bridging_score_bps: u16,
    pub group_count: u16,
    pub min_group_support_bps: u16,
    pub participant_count: u32,
    pub dissent_count: u32,
    pub dissent_log_hash: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
    pub attestation_digest: [u8; 32],
}

impl PluralDeliberationAttestation {
    /// Computa o digest `keccak256(abi.encode(...))` idêntico a `arkhe-reputation`
    /// e `DataCoalitionTreasury.sol`.
    pub fn compute_digest(&self) -> [u8; 32] {
        let domain_hash: [u8; 32] = Keccak256::digest(PLURAL_DELIBERATION_DOMAIN_TAG).into();
        let mut encoded = Vec::with_capacity(12 * 32);
        encoded.extend_from_slice(&domain_hash);
        encoded.extend_from_slice(&self.proposal_id);
        encoded.extend_from_slice(&self.policy_digest);
        encoded.extend_from_slice(&self.execution_digest);
        push_abi_u64(&mut encoded, u64::from(self.bridging_score_bps));
        push_abi_u64(&mut encoded, u64::from(self.group_count));
        push_abi_u64(&mut encoded, u64::from(self.min_group_support_bps));
        push_abi_u64(&mut encoded, u64::from(self.participant_count));
        push_abi_u64(&mut encoded, u64::from(self.dissent_count));
        encoded.extend_from_slice(&self.dissent_log_hash);
        push_abi_u64(&mut encoded, self.issued_at);
        push_abi_u64(&mut encoded, self.expires_at);
        Keccak256::digest(&encoded).into()
    }
}

/// Atestado `P-04` envelopado com assinatura Ed25519 verificável contra [`TrustStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPluralDeliberationAttestation {
    pub attestation: PluralDeliberationAttestation,
    pub key_id: String,
    pub signature_hex: String,
}

impl SignedPluralDeliberationAttestation {
    /// Assina um [`PluralDeliberationAttestation`] com separação de domínio Ed25519.
    pub fn sign(
        mut attestation: PluralDeliberationAttestation,
        key_id: impl Into<String>,
        signing_key: &SigningKey,
    ) -> Self {
        attestation.attestation_digest = attestation.compute_digest();
        let msg = ed25519_signing_message(&attestation.attestation_digest);
        let signature = signing_key.sign(&msg);
        Self {
            attestation,
            key_id: key_id.into(),
            signature_hex: hex::encode(signature.to_bytes()),
        }
    }
}

/// Requisitos fail-closed exigidos por um [`crate::PolicyResolver`] para aprovar
/// contratos de licenciamento de Data Coalitions (`P-06`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluralDeliberationRequirement {
    pub min_bridging_score_bps: u16,
    pub min_group_count: u16,
    pub min_group_support_bps: u16,
    pub require_dissent_log_hash: bool,
}

impl Default for PluralDeliberationRequirement {
    fn default() -> Self {
        Self {
            min_bridging_score_bps: DEFAULT_MIN_BRIDGING_SCORE_BPS,
            min_group_count: DEFAULT_MIN_GROUP_COUNT,
            min_group_support_bps: DEFAULT_MIN_GROUP_SUPPORT_BPS,
            require_dissent_log_hash: true,
        }
    }
}

/// Erros fail-closed na verificação de atestados de deliberação plural (`P-04`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluralDeliberationError {
    MissingAttestation,
    InvalidSchemaVersion(String),
    ProposalMismatch,
    ProposalPreimageMismatch,
    PolicyDigestMismatch,
    ZeroExecutionDigest,
    ExecutionDigestMismatch,
    DigestMismatch,
    UnknownKeyId(String),
    InvalidSignature,
    ExpiredOrNotYetValid,
    InvalidBpsBounds,
    MissingDissentLogHash,
    ZeroParticipants,
    InsufficientGroups { required: u16, actual: u16 },
    PolarizedDeliberation { required_bps: u16, actual_bps: u16 },
    GroupSupportBelowFloor { required_bps: u16, actual_bps: u16 },
}

impl fmt::Display for PluralDeliberationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingAttestation => {
                write!(f, "FAIL_CLOSED: atestado de deliberação plural P-04 ausente")
            }
            Self::InvalidSchemaVersion(v) => {
                write!(f, "FAIL_CLOSED: schema_version inválido para P-04: {v}")
            }
            Self::ProposalMismatch => {
                write!(f, "FAIL_CLOSED: proposal_id diverge do alvo do WorkIntent")
            }
            Self::ProposalPreimageMismatch => {
                write!(
                    f,
                    "FAIL_CLOSED: proposal_id não corresponde à pré-imagem de parameters_digest e proposal_salt"
                )
            }
            Self::PolicyDigestMismatch => {
                write!(f, "FAIL_CLOSED: policy_digest diverge do PolicyBinding ativo")
            }
            Self::ZeroExecutionDigest => {
                write!(f, "FAIL_CLOSED: execution_digest ausente (zero)")
            }
            Self::ExecutionDigestMismatch => {
                write!(
                    f,
                    "FAIL_CLOSED: execution_digest diverge do parameters_digest do WorkIntent"
                )
            }
            Self::DigestMismatch => {
                write!(f, "FAIL_CLOSED: attestation_digest adulterado ou inconsistente")
            }
            Self::UnknownKeyId(id) => {
                write!(f, "FAIL_CLOSED: key_id não confiável no TrustStore: {id}")
            }
            Self::InvalidSignature => {
                write!(f, "FAIL_CLOSED: assinatura Ed25519 do atestado P-04 inválida")
            }
            Self::ExpiredOrNotYetValid => {
                write!(f, "FAIL_CLOSED: atestado P-04 expirado ou fora da janela temporal")
            }
            Self::InvalidBpsBounds => {
                write!(f, "FAIL_CLOSED: métricas em bps fora do intervalo [0, 10000]")
            }
            Self::MissingDissentLogHash => {
                write!(f, "FAIL_CLOSED: hash do registro explícito de dissenso ausente (zero)")
            }
            Self::ZeroParticipants => {
                write!(f, "FAIL_CLOSED: deliberação sem participantes registrados")
            }
            Self::InsufficientGroups { required, actual } => write!(
                f,
                "FAIL_CLOSED: grupos divergentes insuficientes ({actual} < {required})"
            ),
            Self::PolarizedDeliberation {
                required_bps,
                actual_bps,
            } => write!(
                f,
                "FAIL_CLOSED: deliberação polarizada sem bridging mínimo ({actual_bps} bps < {required_bps} bps)"
            ),
            Self::GroupSupportBelowFloor {
                required_bps,
                actual_bps,
            } => write!(
                f,
                "FAIL_CLOSED: apoio mínimo inter-grupos abaixo do piso ({actual_bps} bps < {required_bps} bps)"
            ),
        }
    }
}

impl std::error::Error for PluralDeliberationError {}

/// Deriva o identificador canônico `bytes32` de uma proposta textual via `keccak256`.
pub fn proposal_id_hash(proposal_id: &str) -> [u8; 32] {
    Keccak256::digest(proposal_id.as_bytes()).into()
}

/// Deriva `proposal_id` deterministicamente a partir de `parameters_digest` e `proposal_salt`
/// via `keccak256(abi.encode(keccak256(PROPOSAL_PREIMAGE_DOMAIN_TAG), parameters_digest, proposal_salt))`.
pub fn derive_proposal_id(parameters_digest: Digest32, proposal_salt: [u8; 32]) -> [u8; 32] {
    let domain_hash: [u8; 32] = Keccak256::digest(PROPOSAL_PREIMAGE_DOMAIN_TAG).into();
    let mut encoded = Vec::with_capacity(3 * 32);
    encoded.extend_from_slice(&domain_hash);
    encoded.extend_from_slice(&parameters_digest.0);
    encoded.extend_from_slice(&proposal_salt);
    Keccak256::digest(&encoded).into()
}

/// Verifica um [`SignedPluralDeliberationAttestation`] de forma fail-closed contra
/// `expected_proposal`, [`PolicyBinding`], [`TrustStore`] e [`PluralDeliberationRequirement`].
pub fn verify_signed_attestation(
    signed: &SignedPluralDeliberationAttestation,
    expected_proposal: Digest32,
    expected_execution_digest: Digest32,
    binding: &PolicyBinding,
    requirement: &PluralDeliberationRequirement,
    trust_store: &TrustStore,
    now_unix: u64,
) -> Result<(), PluralDeliberationError> {
    let att = &signed.attestation;
    if att.schema_version != PLURAL_DELIBERATION_SCHEMA_VERSION {
        return Err(PluralDeliberationError::InvalidSchemaVersion(
            att.schema_version.clone(),
        ));
    }
    if att.proposal_id != expected_proposal.0 {
        return Err(PluralDeliberationError::ProposalMismatch);
    }
    if att.policy_digest != binding.policy_digest.0 {
        return Err(PluralDeliberationError::PolicyDigestMismatch);
    }
    if att.execution_digest == [0u8; 32] || expected_execution_digest.0 == [0u8; 32] {
        return Err(PluralDeliberationError::ZeroExecutionDigest);
    }
    if att.execution_digest != expected_execution_digest.0 {
        return Err(PluralDeliberationError::ExecutionDigestMismatch);
    }
    if att.bridging_score_bps > BPS_SCALE || att.min_group_support_bps > BPS_SCALE {
        return Err(PluralDeliberationError::InvalidBpsBounds);
    }
    if att.issued_at == 0 || att.expires_at <= att.issued_at {
        return Err(PluralDeliberationError::ExpiredOrNotYetValid);
    }
    if now_unix < att.issued_at || now_unix > att.expires_at {
        return Err(PluralDeliberationError::ExpiredOrNotYetValid);
    }
    if att.participant_count == 0 {
        return Err(PluralDeliberationError::ZeroParticipants);
    }
    if requirement.require_dissent_log_hash && att.dissent_log_hash == [0u8; 32] {
        return Err(PluralDeliberationError::MissingDissentLogHash);
    }
    let min_groups = requirement.min_group_count.max(DEFAULT_MIN_GROUP_COUNT);
    if att.group_count < min_groups {
        return Err(PluralDeliberationError::InsufficientGroups {
            required: min_groups,
            actual: att.group_count,
        });
    }
    if att.bridging_score_bps < requirement.min_bridging_score_bps {
        return Err(PluralDeliberationError::PolarizedDeliberation {
            required_bps: requirement.min_bridging_score_bps,
            actual_bps: att.bridging_score_bps,
        });
    }
    if att.min_group_support_bps < requirement.min_group_support_bps {
        return Err(PluralDeliberationError::GroupSupportBelowFloor {
            required_bps: requirement.min_group_support_bps,
            actual_bps: att.min_group_support_bps,
        });
    }

    let computed = att.compute_digest();
    if computed != att.attestation_digest {
        return Err(PluralDeliberationError::DigestMismatch);
    }

    let verifying_key = trust_store
        .get(&signed.key_id)
        .ok_or_else(|| PluralDeliberationError::UnknownKeyId(signed.key_id.clone()))?;
    let sig_bytes = hex::decode(&signed.signature_hex)
        .map_err(|_| PluralDeliberationError::InvalidSignature)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| PluralDeliberationError::InvalidSignature)?;
    let signature = Signature::from_bytes(&sig_arr);
    let msg = ed25519_signing_message(&att.attestation_digest);
    verifying_key
        .verify_strict(&msg, &signature)
        .map_err(|_| PluralDeliberationError::InvalidSignature)?;

    Ok(())
}

fn ed25519_signing_message(attestation_digest: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(PLURAL_DELIBERATION_ED25519_DOMAIN.len() + 32);
    msg.extend_from_slice(PLURAL_DELIBERATION_ED25519_DOMAIN);
    msg.extend_from_slice(attestation_digest);
    msg
}

fn push_abi_u64(buf: &mut Vec<u8>, value: u64) {
    buf.extend_from_slice(&[0u8; 24]);
    buf.extend_from_slice(&value.to_be_bytes());
}

#[derive(Debug, Clone)]
struct RegisteredAttestation {
    signed: SignedPluralDeliberationAttestation,
    proposal_salt: [u8; 32],
}

/// Resolvedor de política para Data Coalitions (`P-06`) que reaproveita
/// [`PolicyBinding`] e [`PolicyResolver`], exigindo atestado criptográfico
/// de deliberação plural (`P-04`) para aprovar `SignContract` e `ApproveExpense`.
#[derive(Debug, Clone)]
pub struct DataCoalitionPolicyResolver {
    requirement: PluralDeliberationRequirement,
    trust_store: TrustStore,
    attestations: BTreeMap<Digest32, RegisteredAttestation>,
    now_unix: u64,
}

impl DataCoalitionPolicyResolver {
    pub fn new(
        requirement: PluralDeliberationRequirement,
        trust_store: TrustStore,
        now_unix: u64,
    ) -> Self {
        Self {
            requirement,
            trust_store,
            attestations: BTreeMap::new(),
            now_unix,
        }
    }

    /// Registra um atestado `P-04` assinado indexado por `proposal_id` (`WorkIntent.target`)
    /// juntamente com o `proposal_salt` da pré-imagem de derivação.
    pub fn register_attestation(
        &mut self,
        signed: SignedPluralDeliberationAttestation,
        proposal_salt: [u8; 32],
    ) {
        let key = Digest32(signed.attestation.proposal_id);
        self.attestations.insert(
            key,
            RegisteredAttestation {
                signed,
                proposal_salt,
            },
        );
    }

    /// Atualiza o relógio lógico de avaliação (Unix seconds).
    pub fn set_now_unix(&mut self, now_unix: u64) {
        self.now_unix = now_unix;
    }

    fn requires_plural_gate(intent: &WorkIntent) -> bool {
        matches!(
            intent.intent_type,
            WorkIntentType::SignContract | WorkIntentType::ApproveExpense
        )
    }
}

impl PolicyResolver for DataCoalitionPolicyResolver {
    fn required_plural_deliberation(
        &self,
        intent: &WorkIntent,
        _binding: &PolicyBinding,
    ) -> Option<PluralDeliberationRequirement> {
        if Self::requires_plural_gate(intent) {
            Some(self.requirement.clone())
        } else {
            None
        }
    }

    fn resolve(&self, intent: &WorkIntent, binding: &PolicyBinding) -> PolicyVerdict {
        if Self::requires_plural_gate(intent) {
            let Some(entry) = self.attestations.get(&intent.target) else {
                return PolicyVerdict::Deny(
                    PluralDeliberationError::MissingAttestation.to_string(),
                );
            };
            if intent.parameters_digest.0 == [0u8; 32] {
                return PolicyVerdict::Deny(
                    PluralDeliberationError::ProposalPreimageMismatch.to_string(),
                );
            }
            let expected_proposal = Digest32(derive_proposal_id(
                intent.parameters_digest,
                entry.proposal_salt,
            ));
            if intent.target != expected_proposal {
                return PolicyVerdict::Deny(
                    PluralDeliberationError::ProposalPreimageMismatch.to_string(),
                );
            }
            return match verify_signed_attestation(
                &entry.signed,
                expected_proposal,
                intent.parameters_digest,
                binding,
                &self.requirement,
                &self.trust_store,
                self.now_unix,
            ) {
                Ok(()) => PolicyVerdict::Allow,
                Err(err) => PolicyVerdict::Deny(err.to_string()),
            };
        }

        match intent.intent_type {
            WorkIntentType::DraftDocument
            | WorkIntentType::QueryKnowledgeBase
            | WorkIntentType::Simulate => PolicyVerdict::Allow,
            _ => PolicyVerdict::Deny(
                "FAIL_CLOSED: intent protegido fora do escopo de Data Coalition".into(),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_golden_digest_matches_arkhe_reputation_and_solidity() {
        let att = PluralDeliberationAttestation {
            schema_version: PLURAL_DELIBERATION_SCHEMA_VERSION.to_string(),
            proposal_id: [0x11u8; 32],
            policy_digest: [0x22u8; 32],
            execution_digest: [0x44u8; 32],
            bridging_score_bps: 7_500,
            group_count: 3,
            min_group_support_bps: 6_500,
            participant_count: 12,
            dissent_count: 2,
            dissent_log_hash: [0x33u8; 32],
            issued_at: 1_700_000_000,
            expires_at: 1_700_086_400,
            attestation_digest: [0u8; 32],
        };
        let digest = att.compute_digest();
        assert_eq!(
            hex::encode(digest),
            "0929a2da8e9527184d6bdab31e46346009f0c9720ef7f2f4bccfe7f17c83e909"
        );
    }

    #[test]
    fn plural_deliberation_structs_reject_unknown_fields_fail_closed() {
        let req_val = serde_json::to_value(PluralDeliberationRequirement::default()).unwrap();
        let mut req_obj = req_val.as_object().unwrap().clone();
        req_obj.insert("unexpected_field".into(), serde_json::json!(true));
        let err = serde_json::from_value::<PluralDeliberationRequirement>(
            serde_json::Value::Object(req_obj),
        )
        .expect_err("PluralDeliberationRequirement deve rejeitar campo desconhecido");
        assert!(err.to_string().contains("unknown field"), "erro: {err}");

        let att = PluralDeliberationAttestation {
            schema_version: PLURAL_DELIBERATION_SCHEMA_VERSION.to_string(),
            proposal_id: [0x11u8; 32],
            policy_digest: [0x22u8; 32],
            execution_digest: [0x44u8; 32],
            bridging_score_bps: 7_500,
            group_count: 3,
            min_group_support_bps: 6_500,
            participant_count: 12,
            dissent_count: 2,
            dissent_log_hash: [0x33u8; 32],
            issued_at: 1_700_000_000,
            expires_at: 1_700_086_400,
            attestation_digest: [0u8; 32],
        };
        let mut att_obj = serde_json::to_value(&att)
            .unwrap()
            .as_object()
            .unwrap()
            .clone();
        att_obj.insert("shadow_override".into(), serde_json::json!("bypass"));
        let err = serde_json::from_value::<PluralDeliberationAttestation>(
            serde_json::Value::Object(att_obj),
        )
        .expect_err("PluralDeliberationAttestation deve rejeitar campo desconhecido");
        assert!(err.to_string().contains("unknown field"), "erro: {err}");

        let key = SigningKey::from_bytes(&[9u8; 32]);
        let signed = SignedPluralDeliberationAttestation::sign(att, "plural-k1", &key);
        let mut signed_obj = serde_json::to_value(&signed)
            .unwrap()
            .as_object()
            .unwrap()
            .clone();
        signed_obj.insert("extra_meta".into(), serde_json::json!(1));
        let err = serde_json::from_value::<SignedPluralDeliberationAttestation>(
            serde_json::Value::Object(signed_obj),
        )
        .expect_err("SignedPluralDeliberationAttestation deve rejeitar campo desconhecido");
        assert!(err.to_string().contains("unknown field"), "erro: {err}");
    }
}

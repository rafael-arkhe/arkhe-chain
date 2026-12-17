//! Co-atestação TEE multi-esquema (BN254, BLS12-381 e PQ STARK).
//!
//! Primitivas puras e determinísticas para derivação de `report_data` (64 bytes)
//! vinculada por domínio (`ARKHE-TEE-COATTEST-V1`, com suporte explícito a
//! `ARKHE-TEE-COATTEST-V2` para reconciliação com `proof-scheme-router`) e
//! avaliação fail-closed de políticas de migração de esquemas de prova.

use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::report_data::{derive_report_data_with_domain, REPORT_DATA_LEN};

/// Prefixo de separação de domínio canônico v1 para co-atestação TEE (`proof_scheme_migration_v1.json`).
pub const CO_ATTESTATION_DOMAIN_V1: &[u8] = b"ARKHE-TEE-COATTEST-V1";

/// Prefixo de separação de domínio v2 utilizado no adaptador CosmWasm `proof-scheme-router`.
///
/// Mantido explicitamente separado de [`CO_ATTESTATION_DOMAIN_V1`] para reconciliação
/// controlada antes de migrar `contracts/cosmwasm/proof-scheme-router` para o crate local.
pub const CO_ATTESTATION_DOMAIN_V2: &[u8] = b"ARKHE-TEE-COATTEST-V2";

/// Prefixo padrão de co-atestação TEE (`ARKHE-TEE-COATTEST-V1`).
pub const CO_ATTESTATION_DOMAIN: &[u8] = CO_ATTESTATION_DOMAIN_V1;

/// Prefixo de separação de domínio para provas PQ STARK baseadas em hash.
pub const PQ_STARK_DOMAIN: &[u8] = b"ARKHE-PQ-STARK-HASH-V1";

/// Código de decisão para verificação aprovada.
pub const APPROVED: &str = "APPROVED";

/// Código de rejeição quando o esquema de prova está depreciado, revogado ou após o sunset.
pub const REJECTED_DEPRECATED_PROOF_SCHEME: &str = "REJECTED_DEPRECATED_PROOF_SCHEME";

/// Código de rejeição quando a co-atestação TEE obrigatória está ausente.
pub const REJECTED_MISSING_TEE_ATTESTATION: &str = "REJECTED_MISSING_TEE_ATTESTATION";

/// Código de rejeição quando a co-atestação TEE falha na validação de medição, validade, `report_data` ou assinatura.
pub const REJECTED_INVALID_TEE_ATTESTATION: &str = "REJECTED_INVALID_TEE_ATTESTATION";

/// Código de rejeição quando o esquema de prova não é suportado ou diverge do vínculo do modelo.
pub const REJECTED_UNSUPPORTED_PROOF_SCHEME: &str = "REJECTED_UNSUPPORTED_PROOF_SCHEME";

/// Código de rejeição quando a prova ou o `image_id` é vazio ou inválido.
pub const REJECTED_INVALID_PROOF: &str = "REJECTED_INVALID_PROOF";

/// Erros fail-closed das primitivas de co-atestação TEE.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CoAttestationError {
    /// BN254 Groth16 exige `requires_tee_co_attestation=True` de forma imutável.
    #[error(
        "BN254 exige requires_tee_co_attestation=True de forma imutável devido à margem de ~68 bits"
    )]
    Bn254RequiresTeeCoAttestation,

    /// Identificador de esquema de prova desconhecido.
    #[error("esquema de prova desconhecido: {0}")]
    UnknownProofScheme(String),

    /// Estado de ciclo de vida desconhecido para esquema de prova.
    #[error("estado de esquema de prova desconhecido: {0}")]
    UnknownProofSchemeStatus(String),
}

/// Identificadores canônicos de esquemas de prova ZK/PQ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProofSchemeId {
    /// Groth16 sobre curva BN254 (exige co-atestação TEE imutavelmente).
    #[serde(rename = "PROOF_SCHEME_BN254_GROTH16")]
    Bn254Groth16,
    /// Groth16 sobre curva BLS12-381.
    #[serde(rename = "PROOF_SCHEME_BLS12_381_GROTH16")]
    Bls12_381Groth16,
    /// STARK pós-quântico baseado em hash.
    #[serde(rename = "PROOF_SCHEME_PQ_STARK_HASH")]
    PqStarkHash,
}

impl ProofSchemeId {
    /// Retorna a representação textual canônica do esquema.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Bn254Groth16 => "PROOF_SCHEME_BN254_GROTH16",
            Self::Bls12_381Groth16 => "PROOF_SCHEME_BLS12_381_GROTH16",
            Self::PqStarkHash => "PROOF_SCHEME_PQ_STARK_HASH",
        }
    }
}

impl fmt::Display for ProofSchemeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ProofSchemeId {
    type Err = CoAttestationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "PROOF_SCHEME_BN254_GROTH16" => Ok(Self::Bn254Groth16),
            "PROOF_SCHEME_BLS12_381_GROTH16" => Ok(Self::Bls12_381Groth16),
            "PROOF_SCHEME_PQ_STARK_HASH" => Ok(Self::PqStarkHash),
            other => Err(CoAttestationError::UnknownProofScheme(other.to_string())),
        }
    }
}

/// Estado de ciclo de vida de um esquema de prova.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProofSchemeStatus {
    /// Esquema ativo para novas submissões.
    Active,
    /// Esquema depreciado (rejeitado em verificação).
    Deprecated,
    /// Esquema revogado (rejeitado em verificação).
    Revoked,
}

impl ProofSchemeStatus {
    /// Retorna a representação textual canônica do estado.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::Deprecated => "DEPRECATED",
            Self::Revoked => "REVOKED",
        }
    }
}

impl fmt::Display for ProofSchemeStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ProofSchemeStatus {
    type Err = CoAttestationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ACTIVE" => Ok(Self::Active),
            "DEPRECATED" => Ok(Self::Deprecated),
            "REVOKED" => Ok(Self::Revoked),
            other => Err(CoAttestationError::UnknownProofSchemeStatus(
                other.to_string(),
            )),
        }
    }
}

/// Política de governança de um esquema de prova (espelho de `ModelRegistry.ProofSchemePolicy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofSchemePolicy {
    /// Identificador do esquema de prova.
    pub scheme_id: ProofSchemeId,
    /// Estado de ciclo de vida atual.
    pub status: ProofSchemeStatus,
    /// Timestamp Unix de sunset em segundos (`0` indica ausência de sunset).
    pub sunset_timestamp: u64,
    /// Indica se o esquema exige co-atestação TEE.
    pub requires_tee_co_attestation: bool,
}

impl ProofSchemePolicy {
    /// Constrói e valida a política de esquema de prova aplicando o invariante imutável de BN254.
    pub fn new(
        scheme_id: ProofSchemeId,
        status: ProofSchemeStatus,
        sunset_timestamp: u64,
        requires_tee_co_attestation: bool,
    ) -> Result<Self, CoAttestationError> {
        if scheme_id == ProofSchemeId::Bn254Groth16 && !requires_tee_co_attestation {
            return Err(CoAttestationError::Bn254RequiresTeeCoAttestation);
        }
        Ok(Self {
            scheme_id,
            status,
            sunset_timestamp,
            requires_tee_co_attestation,
        })
    }

    /// Avalia se a política permite o esquema no instante `now_secs` (segundos Unix).
    pub fn evaluate(&self, now_secs: u64) -> (bool, &'static str) {
        if matches!(
            self.status,
            ProofSchemeStatus::Deprecated | ProofSchemeStatus::Revoked
        ) {
            return (false, REJECTED_DEPRECATED_PROOF_SCHEME);
        }
        if self.sunset_timestamp != 0 && now_secs >= self.sunset_timestamp {
            return (false, REJECTED_DEPRECATED_PROOF_SCHEME);
        }
        (true, APPROVED)
    }
}

/// Calcula o digest BLAKE3 (32 bytes) de uma prova bruta.
pub fn proof_digest_blake3(proof_bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(proof_bytes).as_bytes()
}

/// Deriva `report_data` de 64 bytes usando um prefixo de domínio explícito:
/// `BLAKE3(domain || scheme_id || action_digest || proof_digest)` preenchido com 32 bytes zero.
pub fn derive_co_attestation_report_data_with_domain(
    domain: &[u8],
    scheme_id: ProofSchemeId,
    action_digest: &[u8; 32],
    proof_digest: &[u8; 32],
) -> [u8; REPORT_DATA_LEN] {
    let scheme_bytes = scheme_id.as_str().as_bytes();
    let mut payload =
        Vec::with_capacity(scheme_bytes.len() + action_digest.len() + proof_digest.len());
    payload.extend_from_slice(scheme_bytes);
    payload.extend_from_slice(action_digest);
    payload.extend_from_slice(proof_digest);
    derive_report_data_with_domain(domain, &payload)
}

/// Deriva `report_data` de 64 bytes para o domínio padrão `ARKHE-TEE-COATTEST-V1`.
pub fn derive_co_attestation_report_data(
    scheme_id: ProofSchemeId,
    action_digest: &[u8; 32],
    proof_digest: &[u8; 32],
) -> [u8; REPORT_DATA_LEN] {
    derive_co_attestation_report_data_with_domain(
        CO_ATTESTATION_DOMAIN_V1,
        scheme_id,
        action_digest,
        proof_digest,
    )
}

/// Deriva `report_data` de 64 bytes para o domínio `ARKHE-TEE-COATTEST-V2`
/// (reconciliação com `contracts/cosmwasm/proof-scheme-router`).
pub fn derive_co_attestation_report_data_v2(
    scheme_id: ProofSchemeId,
    action_digest: &[u8; 32],
    proof_digest: &[u8; 32],
) -> [u8; REPORT_DATA_LEN] {
    derive_co_attestation_report_data_with_domain(
        CO_ATTESTATION_DOMAIN_V2,
        scheme_id,
        action_digest,
        proof_digest,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTORS_JSON: &str = include_str!(
        "../../../../../python/arkhe-attestation/tests/fixtures/proof_scheme_migration_v1.json"
    );

    #[derive(Deserialize)]
    struct VectorFile {
        domain: String,
        vectors: Vec<VectorEntry>,
    }

    #[derive(Deserialize)]
    struct VectorEntry {
        id: String,
        proof_scheme_id: String,
        image_id_hex: String,
        action_digest_hex: String,
        proof_bytes_hex: String,
        proof_digest_blake3_hex: String,
        expected_tee_report_data_hex: String,
        requires_tee_co_attestation: bool,
    }

    #[test]
    fn deterministic_vectors_match_co_attestation_report_data() {
        let parsed: VectorFile =
            serde_json::from_str(VECTORS_JSON).expect("fixture JSON deve ser válido");
        assert_eq!(parsed.domain, "ARKHE-TEE-COATTEST-V1");
        assert_eq!(parsed.vectors.len(), 3);

        for vec in parsed.vectors {
            let scheme = ProofSchemeId::from_str(&vec.proof_scheme_id)
                .unwrap_or_else(|e| panic!("esquema inválido em {}: {e}", vec.id));
            assert!(
                !vec.image_id_hex.is_empty() && !vec.image_id_hex.chars().all(|c| c == '0'),
                "image_id_hex inválido em {}",
                vec.id
            );
            assert!(vec.requires_tee_co_attestation);

            let proof_bytes = hex::decode(&vec.proof_bytes_hex).expect("proof_bytes_hex válido");
            let proof_digest = proof_digest_blake3(&proof_bytes);
            assert_eq!(
                hex::encode(proof_digest),
                vec.proof_digest_blake3_hex,
                "proof_digest divergente em {}",
                vec.id
            );

            let action_vec = hex::decode(&vec.action_digest_hex).expect("action_digest_hex válido");
            let action_digest: [u8; 32] = action_vec.try_into().expect("action_digest de 32 bytes");

            let report_data =
                derive_co_attestation_report_data(scheme, &action_digest, &proof_digest);
            assert_eq!(
                hex::encode(report_data),
                vec.expected_tee_report_data_hex,
                "report_data divergente em {}",
                vec.id
            );
            assert_eq!(&report_data[32..], &[0u8; 32]);
        }
    }

    #[test]
    fn v2_domain_is_distinct_from_v1() {
        let action_digest = [0x55u8; 32];
        let proof_digest = [0x11u8; 32];
        let v1 = derive_co_attestation_report_data(
            ProofSchemeId::Bn254Groth16,
            &action_digest,
            &proof_digest,
        );
        let v2 = derive_co_attestation_report_data_v2(
            ProofSchemeId::Bn254Groth16,
            &action_digest,
            &proof_digest,
        );
        assert_ne!(v1, v2);
        assert_eq!(&v2[32..], &[0u8; 32]);
    }

    #[test]
    fn bn254_immutably_requires_tee_co_attestation() {
        let err = ProofSchemePolicy::new(
            ProofSchemeId::Bn254Groth16,
            ProofSchemeStatus::Active,
            1_800_086_400,
            false,
        )
        .expect_err("BN254 nunca pode desabilitar requires_tee_co_attestation");
        assert_eq!(err, CoAttestationError::Bn254RequiresTeeCoAttestation);
        assert!(err.to_string().contains("requires_tee_co_attestation=True"));
    }

    #[test]
    fn policy_evaluation_enforces_sunset_and_lifecycle_fail_closed() {
        let now = 1_800_000_000u64;
        let sunset = now + 86_400;

        let bn_policy = ProofSchemePolicy::new(
            ProofSchemeId::Bn254Groth16,
            ProofSchemeStatus::Active,
            sunset,
            true,
        )
        .expect("política BN254 válida");
        assert_eq!(bn_policy.evaluate(now), (true, APPROVED));
        assert_eq!(
            bn_policy.evaluate(sunset),
            (false, REJECTED_DEPRECATED_PROOF_SCHEME)
        );
        assert_eq!(
            bn_policy.evaluate(sunset + 1),
            (false, REJECTED_DEPRECATED_PROOF_SCHEME)
        );

        let deprecated = ProofSchemePolicy::new(
            ProofSchemeId::Bls12_381Groth16,
            ProofSchemeStatus::Deprecated,
            0,
            true,
        )
        .expect("política depreciada válida");
        assert_eq!(
            deprecated.evaluate(now),
            (false, REJECTED_DEPRECATED_PROOF_SCHEME)
        );

        let revoked = ProofSchemePolicy::new(
            ProofSchemeId::PqStarkHash,
            ProofSchemeStatus::Revoked,
            0,
            false,
        )
        .expect("política revogada válida");
        assert_eq!(
            revoked.evaluate(now),
            (false, REJECTED_DEPRECATED_PROOF_SCHEME)
        );

        let active_no_sunset = ProofSchemePolicy::new(
            ProofSchemeId::Bls12_381Groth16,
            ProofSchemeStatus::Active,
            0,
            true,
        )
        .expect("política sem sunset válida");
        assert_eq!(active_no_sunset.evaluate(now), (true, APPROVED));
    }
}

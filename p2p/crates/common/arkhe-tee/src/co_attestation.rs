//! Envelopes de prova ZK/PQ multi-esquema e vínculo de co-atestação TEE
//! WAVS/SGX/TDX com separação de domínio.
//!
//! Integra a derivação de `report_data` do `arkhe-tee` em pipelines de prova
//! multi-esquema (`BN254`, `BLS12-381` e `STARK` pós-quântico baseado em hash)
//! para que toda ação crítica carregue tanto o envelope de prova quanto a
//! atestação TEE vinculada por domínio, além de políticas fail-closed de
//! migração (`ProofSchemePolicy`) e compatibilidade explícita entre o domínio
//! legado V1 (`ARKHE-TEE-COATTEST-V1`, BLAKE3) e o domínio canônico V2
//! (`ARKHE-TEE-COATTEST-V2`, SHA-256, compartilhado com EVM/CosmWasm).

use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::report_data::{derive_report_data_with_domain, REPORT_DATA_LEN};
use crate::types::{Digest32, ReportData64};

/// Prefixo de separação de domínio v1 (BLAKE3) para co-atestação TEE (`proof_scheme_migration_v1.json`).
pub const CO_ATTESTATION_DOMAIN_V1: &[u8] = b"ARKHE-TEE-COATTEST-V1";

/// Prefixo canônico de separação de domínio v2 (SHA-256) compartilhado entre `arkhe-tee`,
/// `arkhe-chain` CosmWasm (`proof-scheme-router`), `WavsSgxTeeVerifier.sol` (EVM)
/// e `quadratic-agi`.
pub const CO_ATTESTATION_DOMAIN_V2: &[u8] = b"ARKHE-TEE-COATTEST-V2";

/// Prefixo canônico de separação de domínio V2 padrão em Rust/CosmWasm/EVM.
pub const CO_ATTESTATION_DOMAIN: &[u8] = CO_ATTESTATION_DOMAIN_V2;

/// Prefixo dedicado de separação de domínio V2 (SHA-256) para derivação de
/// `report_data` com vínculo simultâneo de `workload_id` e [`TrustedBaseManifest`].
pub const CO_ATTESTATION_MANIFEST_DOMAIN: &[u8] = b"ARKHE-TEE-COATTEST-MANIFEST-V2";

/// Prefixo de separação de domínio para provas PQ STARK baseadas em hash.
pub const PQ_STARK_DOMAIN: &[u8] = b"ARKHE-PQ-STARK-HASH-V1";

/// Prefixo de separação de domínio para o resumo canônico de [`TrustedBaseManifest`].
pub const TRUSTED_BASE_MANIFEST_DOMAIN: &[u8] = b"ARKHE-TEE-TRUSTED-BASE-MANIFEST-V1";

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

/// Identificadores canônicos de esquema de prova para migração criptográfica escalonada.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProofSchemeId {
    /// Esquema transitório Juno v30/v31 BN254 Groth16 (~68 bits de margem de segurança).
    /// Exige imutavelmente co-atestação TEE WAVS/SGX simultânea.
    Bn254Groth16,
    /// Curva de emparelhamento alvo de ~128 bits (EIP-2537 / CosmWasm arkworks).
    Bls12381Groth16,
    /// STARK pós-quântico baseado em hash (FRI/Merkle).
    PqHashStark,
}

impl ProofSchemeId {
    /// Rótulo canônico de domínio compatível com identificadores on-chain.
    pub const fn as_tag(self) -> &'static str {
        match self {
            Self::Bn254Groth16 => "PROOF_SCHEME_BN254_GROTH16",
            Self::Bls12381Groth16 => "PROOF_SCHEME_BLS12_381_GROTH16",
            Self::PqHashStark => "PROOF_SCHEME_PQ_STARK_HASH",
        }
    }

    /// Retorna a representação textual canônica do esquema (alias de [`Self::as_tag`]).
    pub const fn as_str(&self) -> &'static str {
        self.as_tag()
    }

    /// Retorna `true` se o esquema exige imutavelmente co-atestação TEE WAVS/SGX.
    pub const fn requires_tee_co_attestation_immutable(self) -> bool {
        matches!(self, Self::Bn254Groth16)
    }
}

impl fmt::Display for ProofSchemeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_tag())
    }
}

impl FromStr for ProofSchemeId {
    type Err = CoAttestationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "PROOF_SCHEME_BN254_GROTH16" => Ok(Self::Bn254Groth16),
            "PROOF_SCHEME_BLS12_381_GROTH16" => Ok(Self::Bls12381Groth16),
            "PROOF_SCHEME_PQ_STARK_HASH" => Ok(Self::PqHashStark),
            other => Err(CoAttestationError::UnknownProofScheme(other.to_string())),
        }
    }
}

/// Estado de ciclo de vida de uma política de esquema de prova.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProofSchemeStatus {
    /// Ativo e elegível para execução.
    Active,
    /// Descontinuado por governança; deve falhar fechado com `REJECTED_DEPRECATED_PROOF_SCHEME`.
    Deprecated,
    /// Revogado em emergência; deve falhar fechado com `REJECTED_DEPRECATED_PROOF_SCHEME`.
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
#[serde(deny_unknown_fields)]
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
        if scheme_id.requires_tee_co_attestation_immutable() && !requires_tee_co_attestation {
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

/// Envelope de prova ZK/PQ rotulado por esquema emitido por provers off-chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchemeProofEnvelope {
    /// Identificador canônico do esquema de prova.
    pub proof_scheme_id: ProofSchemeId,
    /// Identificador não nulo de circuito / imagem guest.
    pub image_id: Digest32,
    /// Bytes brutos da prova específica do esquema.
    pub proof_bytes: Vec<u8>,
    /// Entradas públicas canônicas de 32 bytes.
    pub public_inputs: Vec<Digest32>,
}

impl SchemeProofEnvelope {
    /// Calcula o resumo determinístico BLAKE3 sobre `proof_bytes`.
    pub fn proof_digest(&self) -> Digest32 {
        Digest32::from(proof_digest_blake3(&self.proof_bytes))
    }
}

/// Manifesto explícito da base confiável (*Trusted Base*) embutido em cada
/// [`TeeCoAttestationBundle`] para verificação independente offline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedBaseManifest {
    /// Resumo criptográfico do código-fonte utilizado no build do enclave.
    pub source_hash: String,
    /// Resumo criptográfico do binário compilado executado no enclave.
    pub binary_hash: String,
    /// Versão exata do compilador utilizado para gerar o binário.
    pub compiler_version: String,
    /// Resumo criptográfico do manifesto de axiomas e invariantes confiados.
    pub axioms_manifest_hash: String,
    /// Resumo hexadecimal da medição do enclave (`MRTD` ou `MRENCLAVE`).
    pub enclave_measurement_hex: String,
}

impl TrustedBaseManifest {
    fn is_valid_field(value: &str) -> bool {
        let trimmed = value.trim();
        if trimmed.is_empty() || value != trimmed {
            return false;
        }
        if matches!(
            trimmed.to_ascii_uppercase().as_str(),
            "TODO" | "TBD" | "N/A" | "UNKNOWN" | "PLACEHOLDER"
        ) {
            return false;
        }
        let hex_body = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        !hex_body.is_empty() && !hex_body.bytes().all(|b| b == b'0')
    }

    /// Retorna `true` somente quando todos os campos obrigatórios do manifesto
    /// estão preenchidos sem espaços nas bordas, sem placeholders
    /// (`TODO`/`TBD`/`N/A`/`UNKNOWN`/`PLACEHOLDER`) e sem hashes hexadecimais all-zero.
    pub fn is_complete(&self) -> bool {
        Self::is_valid_field(&self.source_hash)
            && Self::is_valid_field(&self.binary_hash)
            && Self::is_valid_field(&self.compiler_version)
            && Self::is_valid_field(&self.axioms_manifest_hash)
            && Self::is_valid_field(&self.enclave_measurement_hex)
    }

    /// Calcula o resumo determinístico SHA-256 (32 bytes) separado por domínio
    /// e delimitado por comprimento sobre todos os campos do manifesto.
    pub fn digest(&self) -> Digest32 {
        let mut hasher = Sha256::new();
        hasher.update(TRUSTED_BASE_MANIFEST_DOMAIN);
        for field in [
            self.source_hash.as_bytes(),
            self.binary_hash.as_bytes(),
            self.compiler_version.as_bytes(),
            self.axioms_manifest_hash.as_bytes(),
            self.enclave_measurement_hex.as_bytes(),
        ] {
            hasher.update((field.len() as u64).to_be_bytes());
            hasher.update(field);
        }
        let digest: [u8; 32] = hasher.finalize().into();
        Digest32::from(digest)
    }
}

/// Pacote de duplo fator combinando um envelope de prova rotulado por esquema
/// com o compromisso `report_data` TEE WAVS/SGX/TDX vinculado por domínio,
/// a identidade de carga (`workload_id`) e o manifesto obrigatório da base
/// confiável ([`TrustedBaseManifest`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeeCoAttestationBundle {
    /// Envelope de prova ZK ou pós-quântico rotulado por esquema.
    pub envelope: SchemeProofEnvelope,
    /// Resumo da ação ou liquidação vinculado à atestação TEE.
    pub action_digest: Digest32,
    /// Identificador criptográfico obrigatório da carga de trabalho (`workload_id`).
    pub workload_id: Digest32,
    /// Compromisso `report_data` TEE derivado de 64 bytes.
    pub report_data: ReportData64,
    /// Manifesto explícito e obrigatório da base confiável do enclave.
    pub trusted_base_manifest: TrustedBaseManifest,
    /// Carimbo de tempo UNIX (segundos) da emissão da atestação TEE.
    pub issued_at_secs: u64,
}

/// Deriva o `report_data` V2 de 64 bytes sem `workload_id`, vinculando `scheme_tag`,
/// `action_digest` e `proof_digest`:
/// `SHA-256("ARKHE-TEE-COATTEST-V2" || scheme_tag || action_digest || proof_digest)`
/// nos primeiros 32 bytes, preenchido com zeros nos 32 bytes finais.
///
/// Atenção: esta variante omite `workload_id` e **não** substitui a variante com
/// vínculo de `workload_id` ([`derive_co_attestation_report_data_with_workload_bytes`]),
/// exigida em `WavsSgxTeeVerifier.sol` (EVM) e em `proof-scheme-router` (CosmWasm).
pub fn derive_co_attestation_report_data_bytes(
    scheme_tag: &[u8],
    action_digest: &[u8; 32],
    proof_digest: &[u8; 32],
) -> [u8; REPORT_DATA_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(CO_ATTESTATION_DOMAIN);
    hasher.update(scheme_tag);
    hasher.update(action_digest);
    hasher.update(proof_digest);
    let digest = hasher.finalize();

    let mut out = [0u8; REPORT_DATA_LEN];
    out[..32].copy_from_slice(&digest);
    out
}

/// Deriva o `report_data` canônico V2 de 64 bytes com vínculo explícito de `workload_id`:
/// `SHA-256("ARKHE-TEE-COATTEST-V2" || scheme_tag || action_digest || proof_digest || workload_id)`
/// nos primeiros 32 bytes, preenchido com zeros nos 32 bytes finais.
///
/// Compatível byte-a-byte com o pré-compilado nativo `sha256` (0x02) da EVM em
/// `WavsSgxTeeVerifier.sol` (`computeReportDataDigest` / `computeReportDataDigestByTag`)
/// e com `proof-scheme-router` em CosmWasm.
pub fn derive_co_attestation_report_data_with_workload_bytes(
    scheme_tag: &[u8],
    action_digest: &[u8; 32],
    proof_digest: &[u8; 32],
    workload_id: &[u8; 32],
) -> [u8; REPORT_DATA_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(CO_ATTESTATION_DOMAIN);
    hasher.update(scheme_tag);
    hasher.update(action_digest);
    hasher.update(proof_digest);
    hasher.update(workload_id);
    let digest = hasher.finalize();

    let mut out = [0u8; REPORT_DATA_LEN];
    out[..32].copy_from_slice(&digest);
    out
}

/// Deriva o `report_data` canônico V2 de 64 bytes com vínculo explícito de `workload_id`
/// para um [`ProofSchemeId`], `action_digest`, `proof_digest` e `workload_id`.
pub fn derive_co_attestation_report_data_with_workload(
    scheme: ProofSchemeId,
    action_digest: &Digest32,
    proof_digest: &Digest32,
    workload_id: &Digest32,
) -> [u8; REPORT_DATA_LEN] {
    derive_co_attestation_report_data_with_workload_bytes(
        scheme.as_tag().as_bytes(),
        action_digest.as_bytes(),
        proof_digest.as_bytes(),
        workload_id.as_bytes(),
    )
}

/// Deriva o `report_data` canônico V2 de 64 bytes para um [`ProofSchemeId`],
/// `action_digest` e `proof_digest`.
pub fn derive_co_attestation_report_data(
    scheme: ProofSchemeId,
    action_digest: &Digest32,
    proof_digest: &Digest32,
) -> [u8; REPORT_DATA_LEN] {
    derive_co_attestation_report_data_bytes(
        scheme.as_tag().as_bytes(),
        action_digest.as_bytes(),
        proof_digest.as_bytes(),
    )
}

/// Deriva o `report_data` canônico V2 (SHA-256) de 64 bytes usando arrays brutos de 32 bytes.
pub fn derive_co_attestation_report_data_v2(
    scheme_id: ProofSchemeId,
    action_digest: &[u8; 32],
    proof_digest: &[u8; 32],
) -> [u8; REPORT_DATA_LEN] {
    derive_co_attestation_report_data_bytes(
        scheme_id.as_tag().as_bytes(),
        action_digest,
        proof_digest,
    )
}

/// Deriva `report_data` de 64 bytes usando um prefixo de domínio explícito com BLAKE3:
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

/// Deriva `report_data` de 64 bytes para o domínio V1 (`ARKHE-TEE-COATTEST-V1`, BLAKE3),
/// validado contra `proof_scheme_migration_v1.json`.
pub fn derive_co_attestation_report_data_v1(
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

/// Deriva o `report_data` canônico V2 de 64 bytes vinculando `scheme_tag`,
/// `action_digest`, `proof_digest`, `workload_id` e `manifest_digest`
/// ([`TrustedBaseManifest::digest`]) sob o domínio dedicado
/// [`CO_ATTESTATION_MANIFEST_DOMAIN`]:
/// `SHA-256("ARKHE-TEE-COATTEST-MANIFEST-V2" || scheme_tag || action_digest || proof_digest || workload_id || manifest_digest)`
/// nos primeiros 32 bytes, preenchido com zeros nos 32 bytes finais.
pub fn derive_co_attestation_report_data_with_manifest(
    scheme: ProofSchemeId,
    action_digest: &Digest32,
    proof_digest: &Digest32,
    workload_id: &Digest32,
    manifest_digest: &Digest32,
) -> [u8; REPORT_DATA_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(CO_ATTESTATION_MANIFEST_DOMAIN);
    hasher.update(scheme.as_tag().as_bytes());
    hasher.update(action_digest.as_bytes());
    hasher.update(proof_digest.as_bytes());
    hasher.update(workload_id.as_bytes());
    hasher.update(manifest_digest.as_bytes());
    let digest = hasher.finalize();

    let mut out = [0u8; REPORT_DATA_LEN];
    out[..32].copy_from_slice(&digest);
    out
}

/// Constrói um [`TeeCoAttestationBundle`] com `report_data` vinculado por domínio
/// ao envelope de prova, à ação, ao `workload_id` e ao resumo de [`TrustedBaseManifest`].
pub fn build_co_attestation_bundle(
    envelope: SchemeProofEnvelope,
    action_digest: Digest32,
    workload_id: Digest32,
    trusted_base_manifest: TrustedBaseManifest,
    issued_at_secs: u64,
) -> TeeCoAttestationBundle {
    let proof_digest = envelope.proof_digest();
    let manifest_digest = trusted_base_manifest.digest();
    let rd = derive_co_attestation_report_data_with_manifest(
        envelope.proof_scheme_id,
        &action_digest,
        &proof_digest,
        &workload_id,
        &manifest_digest,
    );
    TeeCoAttestationBundle {
        envelope,
        action_digest,
        workload_id,
        report_data: ReportData64::from(rd),
        trusted_base_manifest,
        issued_at_secs,
    }
}

/// Verifica se o `report_data` de um [`TeeCoAttestationBundle`] corresponde a
/// `proof_scheme_id`, `action_digest`, `workload_id`, `envelope.proof_bytes` e
/// ao resumo de um [`TrustedBaseManifest`] completo.
pub fn verify_co_attestation_binding(bundle: &TeeCoAttestationBundle) -> bool {
    if bundle.envelope.proof_bytes.is_empty()
        || bundle.envelope.image_id == Digest32::from([0u8; 32])
        || bundle.action_digest == Digest32::from([0u8; 32])
        || bundle.workload_id == Digest32::from([0u8; 32])
        || !bundle.trusted_base_manifest.is_complete()
        || bundle.issued_at_secs == 0
    {
        return false;
    }
    let manifest_digest = bundle.trusted_base_manifest.digest();
    let expected = derive_co_attestation_report_data_with_manifest(
        bundle.envelope.proof_scheme_id,
        &bundle.action_digest,
        &bundle.envelope.proof_digest(),
        &bundle.workload_id,
        &manifest_digest,
    );
    bundle.report_data.as_bytes() == &expected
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
    fn bn254_immutably_requires_tee_co_attestation() {
        assert!(ProofSchemeId::Bn254Groth16.requires_tee_co_attestation_immutable());
        assert!(!ProofSchemeId::Bls12381Groth16.requires_tee_co_attestation_immutable());
        assert!(!ProofSchemeId::PqHashStark.requires_tee_co_attestation_immutable());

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
    fn report_data_is_domain_and_scheme_separated() {
        let action = Digest32::from([0x55u8; 32]);
        let proof = Digest32::from([0x77u8; 32]);

        let bn = derive_co_attestation_report_data(ProofSchemeId::Bn254Groth16, &action, &proof);
        let bls =
            derive_co_attestation_report_data(ProofSchemeId::Bls12381Groth16, &action, &proof);
        let pq = derive_co_attestation_report_data(ProofSchemeId::PqHashStark, &action, &proof);

        assert_ne!(bn, bls);
        assert_ne!(bls, pq);
        assert_ne!(bn, pq);
        assert!(bn[32..].iter().all(|&b| b == 0));

        // Confirma paridade exata com SHA-256("ARKHE-TEE-COATTEST-V2" || tag || action || proof).
        let mut expected = Sha256::new();
        expected.update(b"ARKHE-TEE-COATTEST-V2");
        expected.update(b"PROOF_SCHEME_BN254_GROTH16");
        expected.update([0x55u8; 32]);
        expected.update([0x77u8; 32]);
        let expected_digest = expected.finalize();
        assert_eq!(&bn[..32], expected_digest.as_slice());
        assert_eq!(
            bn,
            derive_co_attestation_report_data_bytes(
                b"PROOF_SCHEME_BN254_GROTH16",
                &[0x55u8; 32],
                &[0x77u8; 32],
            )
        );
    }

    #[test]
    fn bundle_verification_accepts_valid_and_rejects_tampered() {
        let env = SchemeProofEnvelope {
            proof_scheme_id: ProofSchemeId::Bls12381Groth16,
            image_id: Digest32::from([0x11u8; 32]),
            proof_bytes: vec![0xab; 192],
            public_inputs: vec![Digest32::from([0x01u8; 32]), Digest32::from([0x02u8; 32])],
        };
        let manifest = TrustedBaseManifest {
            source_hash: "11".repeat(32),
            binary_hash: "22".repeat(32),
            compiler_version: "rustc 1.85.0".to_string(),
            axioms_manifest_hash: "33".repeat(32),
            enclave_measurement_hex: "aa".repeat(48),
        };
        let bundle = build_co_attestation_bundle(
            env,
            Digest32::from([0x55u8; 32]),
            Digest32::from([0x33u8; 32]),
            manifest,
            1_800_000_000,
        );
        assert!(verify_co_attestation_binding(&bundle));

        let mut tampered_scheme = bundle.clone();
        tampered_scheme.envelope.proof_scheme_id = ProofSchemeId::Bn254Groth16;
        assert!(!verify_co_attestation_binding(&tampered_scheme));

        let mut tampered_proof = bundle.clone();
        tampered_proof.envelope.proof_bytes[0] ^= 0x01;
        assert!(!verify_co_attestation_binding(&tampered_proof));

        let mut tampered_source = bundle.clone();
        tampered_source.trusted_base_manifest.source_hash = "ff".repeat(32);
        assert!(!verify_co_attestation_binding(&tampered_source));

        let mut tampered_compiler = bundle.clone();
        tampered_compiler.trusted_base_manifest.compiler_version = "rustc 1.86.0".to_string();
        assert!(!verify_co_attestation_binding(&tampered_compiler));

        let mut tampered_workload = bundle.clone();
        tampered_workload.workload_id = Digest32::from([0x99u8; 32]);
        assert!(!verify_co_attestation_binding(&tampered_workload));

        let mut tampered_action = bundle.clone();
        tampered_action.action_digest = Digest32::from([0x88u8; 32]);
        assert!(!verify_co_attestation_binding(&tampered_action));
    }

    #[test]
    fn manifest_domain_is_separated_from_workload_domain() {
        let action = Digest32::from([0x55u8; 32]);
        let proof = Digest32::from([0x77u8; 32]);
        let workload = Digest32::from([0x33u8; 32]);

        let with_workload = derive_co_attestation_report_data_with_workload(
            ProofSchemeId::Bn254Groth16,
            &action,
            &proof,
            &workload,
        );
        let with_manifest = derive_co_attestation_report_data_with_manifest(
            ProofSchemeId::Bn254Groth16,
            &action,
            &proof,
            &workload,
            &workload,
        );

        assert_ne!(CO_ATTESTATION_MANIFEST_DOMAIN, CO_ATTESTATION_DOMAIN);
        assert_ne!(with_workload, with_manifest);
        assert_eq!(&with_manifest[32..], &[0u8; 32]);

        let mut expected = Sha256::new();
        expected.update(b"ARKHE-TEE-COATTEST-MANIFEST-V2");
        expected.update(b"PROOF_SCHEME_BN254_GROTH16");
        expected.update([0x55u8; 32]);
        expected.update([0x77u8; 32]);
        expected.update([0x33u8; 32]);
        expected.update([0x33u8; 32]);
        let expected_digest = expected.finalize();
        assert_eq!(&with_manifest[..32], expected_digest.as_slice());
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
                derive_co_attestation_report_data_v1(scheme, &action_digest, &proof_digest);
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
        let v1 = derive_co_attestation_report_data_v1(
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
            ProofSchemeId::Bls12381Groth16,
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
            ProofSchemeId::PqHashStark,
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
            ProofSchemeId::Bls12381Groth16,
            ProofSchemeStatus::Active,
            0,
            true,
        )
        .expect("política sem sunset válida");
        assert_eq!(active_no_sunset.evaluate(now), (true, APPROVED));
    }

    const CROSS_VM_VECTORS_JSON: &str =
        include_str!("../../../../../contracts/golden-vectors/cross-vm-vectors.json");

    #[derive(Deserialize)]
    struct CrossVmVectorsFile {
        proof_scheme_router: CrossVmProofSchemeRouterSection,
    }

    #[derive(Deserialize)]
    struct CrossVmProofSchemeRouterSection {
        tee_co_attestation_v2_vectors: Vec<CrossVmTeeV2Vector>,
    }

    #[derive(Deserialize)]
    struct CrossVmTeeV2Vector {
        name: String,
        domain: String,
        scheme_name: String,
        action_digest_hex: String,
        proof_digest_hex: String,
        workload_id_hex: String,
        expected_report_data_digest_sha256: String,
        expected_report_data_hex: String,
    }

    fn decode_prefixed_hex32(raw: &str) -> [u8; 32] {
        let stripped = raw.strip_prefix("0x").unwrap_or(raw);
        hex::decode(stripped)
            .expect("hex32 válido")
            .try_into()
            .expect("comprimento exato de 32 bytes")
    }

    #[test]
    fn test_co_attestation_v2_workload_binding_matches_cross_vm_golden_vector() {
        let parsed: CrossVmVectorsFile = serde_json::from_str(CROSS_VM_VECTORS_JSON)
            .expect("cross-vm-vectors.json deve ser válido");
        let vectors = &parsed.proof_scheme_router.tee_co_attestation_v2_vectors;
        assert!(
            vectors.len() >= 2,
            "cross-vm-vectors.json deve conter ao menos 2 vetores tee_co_attestation_v2_vectors"
        );

        for vec in vectors {
            assert_eq!(
                vec.domain.as_bytes(),
                CO_ATTESTATION_DOMAIN_V2,
                "domínio divergente em {}",
                vec.name
            );
            let scheme = ProofSchemeId::from_str(&vec.scheme_name)
                .unwrap_or_else(|e| panic!("esquema inválido em {}: {e}", vec.name));
            let action_digest = decode_prefixed_hex32(&vec.action_digest_hex);
            let proof_digest = decode_prefixed_hex32(&vec.proof_digest_hex);
            let workload_id = decode_prefixed_hex32(&vec.workload_id_hex);
            let expected_digest = decode_prefixed_hex32(&vec.expected_report_data_digest_sha256);
            let expected_full = hex::decode(
                vec.expected_report_data_hex
                    .strip_prefix("0x")
                    .unwrap_or(&vec.expected_report_data_hex),
            )
            .expect("expected_report_data_hex válido");

            let actual_bytes = derive_co_attestation_report_data_with_workload_bytes(
                vec.scheme_name.as_bytes(),
                &action_digest,
                &proof_digest,
                &workload_id,
            );
            let actual_typed = derive_co_attestation_report_data_with_workload(
                scheme,
                &Digest32::from(action_digest),
                &Digest32::from(proof_digest),
                &Digest32::from(workload_id),
            );

            assert_eq!(
                actual_bytes, actual_typed,
                "wrapper tipado divergente em {}",
                vec.name
            );
            assert_eq!(
                &actual_bytes[..32],
                &expected_digest,
                "digest report_data V2 divergente em {}",
                vec.name
            );
            assert_eq!(&actual_bytes[32..], &[0u8; 32]);
            assert_eq!(
                actual_bytes.as_slice(),
                expected_full.as_slice(),
                "report_data completo de 64 bytes divergente em {}",
                vec.name
            );

            // A variante sem workload_id e a ordem invertida não devem coincidir com o vetor canônico.
            let without_workload = derive_co_attestation_report_data_bytes(
                vec.scheme_name.as_bytes(),
                &action_digest,
                &proof_digest,
            );
            assert_ne!(&without_workload[..32], &expected_digest);

            let swapped = derive_co_attestation_report_data_with_workload_bytes(
                vec.scheme_name.as_bytes(),
                &action_digest,
                &workload_id,
                &proof_digest,
            );
            assert_ne!(&swapped[..32], &expected_digest);
        }
    }
}

//! Envelopes de prova multi-esquema ZK/PQ e vinculação de co-atestação TEE
//! WAVS/SGX/TDX com separação de domínio.
//!
//! Define a interface pública `arkhe_tee::co_attestation` compartilhada entre
//! `arkhe-tee`, `proof-scheme-router` (CosmWasm) e `WavsSgxTeeVerifier.sol` (EVM).

use serde::{Deserialize, Serialize};

use crate::report_data::REPORT_DATA_LEN;
use crate::types::{Digest32, ReportData64};

/// Prefixo canônico de separação de domínio V2 compartilhado entre `arkhe-tee`,
/// `arkhe-chain` CosmWasm (`proof-scheme-router`), `WavsSgxTeeVerifier.sol` (EVM)
/// e `quadratic-agi`.
pub const CO_ATTESTATION_DOMAIN: &[u8] = b"ARKHE-TEE-COATTEST-V2";

/// Prefixo legado de separação de domínio V1 (`ARKHE-TEE-COATTEST-V1`) usado pelos
/// perfis de conformidade federada [`CoAttestationProfile::CosmWasmBlake3V1`] e
/// [`CoAttestationProfile::EvmKeccak256V1`].
pub const CO_ATTESTATION_DOMAIN_V1: &[u8] = b"ARKHE-TEE-COATTEST-V1";

/// Perfil de verificador on-chain para derivação de `report_data` de co-atestação TEE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CoAttestationProfile {
    /// Perfil V1 CosmWasm `proof-scheme-router` (BLAKE3).
    CosmWasmBlake3V1,
    /// Perfil V1 EVM `WavsSgxTeeVerifier.sol` (Keccak256).
    EvmKeccak256V1,
}

impl CoAttestationProfile {
    /// Identificador textual canônico para vetores de conformidade e telemetria.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CosmWasmBlake3V1 => "cosmwasm-blake3-v1",
            Self::EvmKeccak256V1 => "evm-keccak256-v1",
        }
    }
}

/// Calcula `keccak256("ARKHE-TEE-COATTEST-V1")`, compatível com `WavsSgxTeeVerifier.TEE_CO_ATTESTATION_DOMAIN`.
pub fn evm_co_attestation_domain_hash() -> Digest32 {
    unimplemented!("implementado no commit de implementação de co_attestation")
}

/// Identificadores canônicos de esquema de prova para migração criptográfica em estágios.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProofSchemeId {
    /// BN254 Groth16 transicional (~68 bits), exigindo co-atestação TEE simultânea.
    Bn254Groth16,
    /// Curva de pareamento BLS12-381 (~128 bits).
    Bls12381Groth16,
    /// STARK pós-quântico baseado em hash.
    PqHashStark,
}

impl ProofSchemeId {
    /// Tag canônica de domínio/wire correspondente aos identificadores on-chain.
    pub const fn as_tag(self) -> &'static str {
        match self {
            Self::Bn254Groth16 => "PROOF_SCHEME_BN254_GROTH16",
            Self::Bls12381Groth16 => "PROOF_SCHEME_BLS12_381_GROTH16",
            Self::PqHashStark => "PROOF_SCHEME_PQ_STARK_HASH",
        }
    }

    /// Verdadeiro quando o esquema exige imutavelmente co-atestação TEE simultânea.
    pub const fn requires_tee_co_attestation_immutable(self) -> bool {
        matches!(self, Self::Bn254Groth16)
    }

    /// Identificador `bytes32` EVM (`keccak256(self.as_tag())`).
    pub fn evm_scheme_id(self) -> Digest32 {
        unimplemented!("implementado no commit de implementação de co_attestation")
    }
}

/// Estado de ciclo de vida de uma política de esquema de prova.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProofSchemeStatus {
    /// Ativo e elegível para execução.
    Active,
    /// Depreciado por governança; deve falhar fechado.
    Deprecated,
    /// Revogado em emergência; deve falhar fechado.
    Revoked,
}

/// Envelope de prova ZK/PQ identificado por esquema emitido por provadores off-chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemeProofEnvelope {
    /// Identificador canônico do esquema de prova.
    pub proof_scheme_id: ProofSchemeId,
    /// Identificador não-nulo do circuito ou imagem guest.
    pub image_id: Digest32,
    /// Bytes brutos da prova específica do esquema.
    pub proof_bytes: Vec<u8>,
    /// Entradas públicas canônicas de 32 bytes.
    pub public_inputs: Vec<Digest32>,
}

impl SchemeProofEnvelope {
    /// Calcula o digest determinístico BLAKE3 sobre `proof_bytes`.
    pub fn proof_digest(&self) -> Digest32 {
        unimplemented!("implementado no commit de implementação de co_attestation")
    }
}

/// Pacote de duplo fator combinando envelope de prova e compromisso `report_data` TEE.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeeCoAttestationBundle {
    /// Envelope de prova ZK ou pós-quântico.
    pub envelope: SchemeProofEnvelope,
    /// Digest de ação ou liquidação vinculado à atestação TEE.
    pub action_digest: Digest32,
    /// Compromisso `report_data` TEE de 64 bytes derivado.
    pub report_data: ReportData64,
    /// Medição do enclave (`MRTD` ou `MRENCLAVE`) em hexadecimal.
    pub enclave_measurement_hex: String,
    /// Timestamp UNIX (em segundos) da emissão da atestação TEE.
    pub issued_at_secs: u64,
}

/// Deriva o `report_data` canônico V2 de 64 bytes vinculando `scheme_tag`,
/// `action_digest` e `proof_digest`:
/// `SHA-256("ARKHE-TEE-COATTEST-V2" || scheme_tag || action_digest || proof_digest)`
/// nos primeiros 32 bytes, preenchido com zeros nos 32 bytes finais.
pub fn derive_co_attestation_report_data_bytes(
    _scheme_tag: &[u8],
    _action_digest: &[u8; 32],
    _proof_digest: &[u8; 32],
) -> [u8; REPORT_DATA_LEN] {
    unimplemented!("implementado no commit de implementação de co_attestation")
}

/// Deriva o `report_data` canônico V2 de 64 bytes para um [`ProofSchemeId`],
/// `action_digest` e `proof_digest`.
pub fn derive_co_attestation_report_data(
    _scheme: ProofSchemeId,
    _action_digest: &Digest32,
    _proof_digest: &Digest32,
) -> [u8; REPORT_DATA_LEN] {
    unimplemented!("implementado no commit de implementação de co_attestation")
}

/// Deriva o digest EVM de 32 bytes compatível com `WavsSgxTeeVerifier.computeReportDataDigest`.
pub fn derive_evm_report_data_digest(
    _scheme: ProofSchemeId,
    _action_digest: &Digest32,
    _proof_digest: &Digest32,
) -> Digest32 {
    unimplemented!("implementado no commit de implementação de co_attestation")
}

/// Deriva o `report_data` TEE de 64 bytes para o perfil EVM (`WavsSgxTeeVerifier.sol`).
pub fn derive_co_attestation_report_data_evm(
    _scheme: ProofSchemeId,
    _action_digest: &Digest32,
    _proof_digest: &Digest32,
) -> [u8; REPORT_DATA_LEN] {
    unimplemented!("implementado no commit de implementação de co_attestation")
}

/// Deriva o `report_data` TEE de 64 bytes segundo um [`CoAttestationProfile`] explícito.
pub fn derive_co_attestation_report_data_for_profile(
    _profile: CoAttestationProfile,
    _scheme: ProofSchemeId,
    _action_digest: &Digest32,
    _proof_digest: &Digest32,
) -> [u8; REPORT_DATA_LEN] {
    unimplemented!("implementado no commit de implementação de co_attestation")
}

/// Constrói um [`TeeCoAttestationBundle`] com `report_data` para o perfil CosmWasm BLAKE3.
pub fn build_co_attestation_bundle(
    _envelope: SchemeProofEnvelope,
    _action_digest: Digest32,
    _enclave_measurement_hex: String,
    _issued_at_secs: u64,
) -> TeeCoAttestationBundle {
    unimplemented!("implementado no commit de implementação de co_attestation")
}

/// Constrói um [`TeeCoAttestationBundle`] com `report_data` para um [`CoAttestationProfile`] explícito.
pub fn build_co_attestation_bundle_for_profile(
    _profile: CoAttestationProfile,
    _envelope: SchemeProofEnvelope,
    _action_digest: Digest32,
    _enclave_measurement_hex: String,
    _issued_at_secs: u64,
) -> TeeCoAttestationBundle {
    unimplemented!("implementado no commit de implementação de co_attestation")
}

/// Verifica se o `report_data` de um [`TeeCoAttestationBundle`] corresponde aos seus campos
/// sob o perfil CosmWasm BLAKE3.
pub fn verify_co_attestation_binding(_bundle: &TeeCoAttestationBundle) -> bool {
    unimplemented!("implementado no commit de implementação de co_attestation")
}

/// Verifica se o `report_data` de um [`TeeCoAttestationBundle`] corresponde aos seus campos
/// sob um [`CoAttestationProfile`] explícito.
pub fn verify_co_attestation_binding_for_profile(
    _profile: CoAttestationProfile,
    _bundle: &TeeCoAttestationBundle,
) -> bool {
    unimplemented!("implementado no commit de implementação de co_attestation")
}

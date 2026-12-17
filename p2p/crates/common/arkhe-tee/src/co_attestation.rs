//! Envelopes de prova ZK/PQ multi-esquema e vínculo de co-atestação TEE
//! WAVS/SGX/TDX com separação de domínio.
//!
//! Integra a derivação de `report_data` do `arkhe-tee` em pipelines de prova
//! multi-esquema (`BN254`, `BLS12-381` e `STARK` pós-quântico baseado em hash)
//! para que toda ação crítica carregue tanto o envelope de prova quanto a
//! atestação TEE vinculada por domínio.

use serde::{Deserialize, Serialize};

use crate::report_data::REPORT_DATA_LEN;
use crate::types::{Digest32, ReportData64};

/// Prefixo canônico de separação de domínio V2 compartilhado entre `arkhe-tee`,
/// `arkhe-chain` CosmWasm (`proof-scheme-router`), `WavsSgxTeeVerifier.sol` (EVM)
/// e `quadratic-agi`.
pub const CO_ATTESTATION_DOMAIN: &[u8] = b"ARKHE-TEE-COATTEST-V2";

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

    /// Retorna `true` se o esquema exige imutavelmente co-atestação TEE WAVS/SGX.
    pub const fn requires_tee_co_attestation_immutable(self) -> bool {
        matches!(self, Self::Bn254Groth16)
    }
}

/// Estado de ciclo de vida de uma política de esquema de prova.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProofSchemeStatus {
    /// Ativo e elegível para execução.
    Active,
    /// Descontinuado por governança; deve falhar fechado com `REJECTED_DEPRECATED_PROOF_SCHEME`.
    Deprecated,
    /// Revogado em emergência; deve falhar fechado com `REJECTED_DEPRECATED_PROOF_SCHEME`.
    Revoked,
}

/// Envelope de prova ZK/PQ rotulado por esquema emitido por provers off-chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
        unimplemented!("co_attestation implementation pending")
    }
}

/// Pacote de duplo fator combinando um envelope de prova rotulado por esquema
/// com o compromisso `report_data` TEE WAVS/SGX/TDX vinculado por domínio.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeeCoAttestationBundle {
    /// Envelope de prova ZK ou pós-quântico rotulado por esquema.
    pub envelope: SchemeProofEnvelope,
    /// Resumo da ação ou liquidação vinculado à atestação TEE.
    pub action_digest: Digest32,
    /// Compromisso `report_data` TEE derivado de 64 bytes.
    pub report_data: ReportData64,
    /// Resumo hexadecimal da medição do enclave (`MRTD` ou `MRENCLAVE`).
    pub enclave_measurement_hex: String,
    /// Carimbo de tempo UNIX (segundos) da emissão da atestação TEE.
    pub issued_at_secs: u64,
}

/// Deriva o `report_data` canônico V2 de 64 bytes vinculando `scheme_tag`,
/// `action_digest` e `proof_digest`:
/// `SHA-256("ARKHE-TEE-COATTEST-V2" || scheme_tag || action_digest || proof_digest)`
/// nos primeiros 32 bytes, preenchido com zeros nos 32 bytes finais.
///
/// Compatível byte-a-byte com o pré-compilado nativo `sha256` (0x02) da EVM em
/// `WavsSgxTeeVerifier.sol` e com `proof-scheme-router` em CosmWasm.
pub fn derive_co_attestation_report_data_bytes(
    _scheme_tag: &[u8],
    _action_digest: &[u8; 32],
    _proof_digest: &[u8; 32],
) -> [u8; REPORT_DATA_LEN] {
    unimplemented!("co_attestation implementation pending")
}

/// Deriva o `report_data` canônico V2 de 64 bytes para um [`ProofSchemeId`],
/// `action_digest` e `proof_digest`.
pub fn derive_co_attestation_report_data(
    _scheme: ProofSchemeId,
    _action_digest: &Digest32,
    _proof_digest: &Digest32,
) -> [u8; REPORT_DATA_LEN] {
    unimplemented!("co_attestation implementation pending")
}

/// Constrói um [`TeeCoAttestationBundle`] com `report_data` vinculado por domínio.
pub fn build_co_attestation_bundle(
    _envelope: SchemeProofEnvelope,
    _action_digest: Digest32,
    _enclave_measurement_hex: String,
    _issued_at_secs: u64,
) -> TeeCoAttestationBundle {
    unimplemented!("co_attestation implementation pending")
}

/// Verifica se o `report_data` de um [`TeeCoAttestationBundle`] corresponde a
/// `proof_scheme_id`, `action_digest` e `envelope.proof_bytes`.
pub fn verify_co_attestation_binding(_bundle: &TeeCoAttestationBundle) -> bool {
    unimplemented!("co_attestation implementation pending")
}

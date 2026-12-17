//! Envelopes de prova ZK/PQ multi-esquema e vínculo de co-atestação TEE
//! WAVS/SGX/TDX com separação de domínio.
//!
//! Integra a derivação de `report_data` do `arkhe-tee` em pipelines de prova
//! multi-esquema (`BN254`, `BLS12-381` e `STARK` pós-quântico baseado em hash)
//! para que toda ação crítica carregue tanto o envelope de prova quanto a
//! atestação TEE vinculada por domínio.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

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
        Digest32::from(*blake3::hash(&self.proof_bytes).as_bytes())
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

/// Constrói um [`TeeCoAttestationBundle`] com `report_data` vinculado por domínio.
pub fn build_co_attestation_bundle(
    envelope: SchemeProofEnvelope,
    action_digest: Digest32,
    enclave_measurement_hex: String,
    issued_at_secs: u64,
) -> TeeCoAttestationBundle {
    let proof_digest = envelope.proof_digest();
    let rd =
        derive_co_attestation_report_data(envelope.proof_scheme_id, &action_digest, &proof_digest);
    TeeCoAttestationBundle {
        envelope,
        action_digest,
        report_data: ReportData64::from(rd),
        enclave_measurement_hex,
        issued_at_secs,
    }
}

/// Verifica se o `report_data` de um [`TeeCoAttestationBundle`] corresponde a
/// `proof_scheme_id`, `action_digest` e `envelope.proof_bytes`.
pub fn verify_co_attestation_binding(bundle: &TeeCoAttestationBundle) -> bool {
    if bundle.envelope.proof_bytes.is_empty()
        || bundle.envelope.image_id == Digest32::from([0u8; 32])
        || bundle.enclave_measurement_hex.trim().is_empty()
        || bundle.issued_at_secs == 0
    {
        return false;
    }
    let expected = derive_co_attestation_report_data(
        bundle.envelope.proof_scheme_id,
        &bundle.action_digest,
        &bundle.envelope.proof_digest(),
    );
    bundle.report_data.as_bytes() == &expected
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bn254_immutably_requires_tee_co_attestation() {
        assert!(ProofSchemeId::Bn254Groth16.requires_tee_co_attestation_immutable());
        assert!(!ProofSchemeId::Bls12381Groth16.requires_tee_co_attestation_immutable());
        assert!(!ProofSchemeId::PqHashStark.requires_tee_co_attestation_immutable());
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
        let bundle = build_co_attestation_bundle(
            env,
            Digest32::from([0x55u8; 32]),
            "aa".repeat(48),
            1_800_000_000,
        );
        assert!(verify_co_attestation_binding(&bundle));

        let mut tampered_scheme = bundle.clone();
        tampered_scheme.envelope.proof_scheme_id = ProofSchemeId::Bn254Groth16;
        assert!(!verify_co_attestation_binding(&tampered_scheme));

        let mut tampered_proof = bundle.clone();
        tampered_proof.envelope.proof_bytes[0] ^= 0x01;
        assert!(!verify_co_attestation_binding(&tampered_proof));
    }
}

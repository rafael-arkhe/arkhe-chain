use arkhe_pqc_core::MlDsa65PublicKey;
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha3::{Digest as Sha3Digest, Keccak256};
use std::collections::{BTreeMap, HashMap, HashSet};

pub const SETTLEMENT_DOMAIN: &[u8] = b"arkhe.hyperspace.payment_settlement.v2";
pub const SETTLEMENT_FIPS204_CONTEXT: &[u8] = b"arkhe-hybrid-pqc-v1";
/// Contexto canônico NIST FIPS 204 para reivindicações de inferência AFiR v2
/// (compatível com `arkhe_afir::AFIR_V2_FIPS204_CONTEXT`).
pub const AFIR_INFERENCE_FIPS204_CONTEXT: &[u8] = b"arkhe-afir-v2";
pub const VALIDATOR_SET_DOMAIN: &str = "ARKHE:OPENCLAW:VALIDATOR_SET:v1";
pub const BFT_VOTE_DOMAIN: &str = "ARKHE:OPENCLAW:BFT_VOTE:v2";
pub const QUORUM_CERTIFICATE_DOMAIN: &str = "ARKHE:OPENCLAW:QUORUM_CERTIFICATE:v1";
/// Domínio canônico do payload assinado de um recibo AFiR v2
/// (paridade estrita com `arkhe_afir::AfirReceipt::compute_signing_payload`).
pub const AFIR_RECEIPT_V2_DOMAIN: &[u8] = b"AFIR:RECEIPT:v2:";
/// Versão canônica do protocolo de recibo AFiR verificada no guest zkVM.
pub const AFIR_RECEIPT_VERSION: u8 = 2;
pub const TDX_REPORT_DATA_DOMAIN: &[u8] = b"ARKHE:TDX:INFERENCE_CLAIM:v1";
pub const ZKML_PUBLIC_INPUTS_DOMAIN: &[u8] = b"ARKHE:ZKML:INFERENCE_CLAIM:v1";

pub const TDX_DCAP_QUOTE_VERSION_4: u16 = 4;
pub const TDX_DCAP_ATT_KEY_TYPE_ECDSA_P256: u16 = 2;
pub const TDX_DCAP_TEE_TYPE_TDX: u32 = 0x0000_0081;
pub const TDX_DCAP_HEADER_LEN: usize = 48;
pub const TDX_DCAP_TD10_BODY_LEN: usize = 584;
pub const TDX_DCAP_MIN_QUOTE_LEN: usize = TDX_DCAP_HEADER_LEN + TDX_DCAP_TD10_BODY_LEN;
pub const TDX_DCAP_MRTD_OFFSET: usize = TDX_DCAP_HEADER_LEN + 136;
pub const TDX_DCAP_MRTD_LEN: usize = 48;
pub const TDX_DCAP_REPORT_DATA_OFFSET: usize = TDX_DCAP_HEADER_LEN + 520;
pub const TDX_DCAP_REPORT_DATA_LEN: usize = 64;

pub const MLDSA65_PK_LEN: usize = 1952;
pub const MLDSA65_SIG_LEN: usize = 3309;

/// Versão canônica da ABI dos journals públicos emitidos pelo `arkhe-zkvm-guest`.
pub const ZKVM_JOURNAL_ABI_VERSION: u64 = 1;

/// Tamanho em bytes do prefixo ABI [`GuestJournalHeader`] (`bytes32 workload_id || uint64 abi_version`).
pub const GUEST_JOURNAL_HEADER_ABI_LEN: usize = 2 * 32;

/// Separador de domínio canônico para o `workload_id` do programa de liquidação ML-DSA-65.
pub const SETTLEMENT_WORKLOAD_DOMAIN: &[u8] = b"ARKHE:ZKVM:WORKLOAD:SETTLEMENT:v1";

/// Separador de domínio canônico para o `workload_id` do programa de quórum BFT OpenCLAW.
pub const BFT_QUORUM_WORKLOAD_DOMAIN: &[u8] = b"ARKHE:ZKVM:WORKLOAD:BFT_QUORUM:v1";

/// Separador de domínio canônico para o `workload_id` do programa de atestação de inferência.
pub const INFERENCE_CLAIM_WORKLOAD_DOMAIN: &[u8] = b"ARKHE:ZKVM:WORKLOAD:INFERENCE_CLAIM:v1";

/// Identificador determinístico de workload (`BLAKE3(SETTLEMENT_WORKLOAD_DOMAIN)`).
pub const SETTLEMENT_WORKLOAD_ID: [u8; 32] = [
    0x04, 0x08, 0xda, 0xef, 0xc7, 0x9c, 0x8e, 0x6b, 0x44, 0x05, 0x65, 0xe8, 0xce, 0x00, 0xb4, 0x10,
    0x0d, 0x0f, 0xfa, 0x95, 0x80, 0xa9, 0x7d, 0x85, 0xae, 0xea, 0xde, 0xdb, 0x97, 0xde, 0xe3, 0x1b,
];

/// Identificador determinístico de workload (`BLAKE3(BFT_QUORUM_WORKLOAD_DOMAIN)`).
pub const BFT_QUORUM_WORKLOAD_ID: [u8; 32] = [
    0xe4, 0x0a, 0x15, 0xc6, 0xaa, 0x57, 0xa7, 0x5d, 0x36, 0x1a, 0x5f, 0x75, 0x5c, 0x7e, 0xa4, 0x78,
    0x32, 0x26, 0x2e, 0x64, 0x75, 0x91, 0x7c, 0x54, 0x49, 0x70, 0x09, 0xe4, 0x79, 0x7d, 0x29, 0xd5,
];

/// Identificador determinístico de workload (`BLAKE3(INFERENCE_CLAIM_WORKLOAD_DOMAIN)`).
pub const INFERENCE_CLAIM_WORKLOAD_ID: [u8; 32] = [
    0x06, 0x61, 0xf0, 0xa2, 0xa2, 0x0e, 0x7d, 0xe5, 0x37, 0x55, 0xb1, 0x37, 0x0e, 0x4d, 0xc5, 0xd4,
    0x9c, 0xa5, 0xea, 0xf4, 0x7a, 0xc4, 0x1e, 0xc2, 0x4a, 0x94, 0x64, 0xc7, 0x4d, 0xd0, 0x57, 0xf3,
];

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum GuestError {
    #[error("Lote de vouchers de liquidação não pode estar vazio")]
    EmptySettlementBatch,
    #[error("Chave pública ML-DSA-65 inválida ou incompatível com o hash fixado")]
    InvalidSenderPubkey,
    #[error("Assinatura ML-DSA-65 inválida no voucher de nonce {nonce}")]
    InvalidMlDsa65Signature { nonce: u64 },
    #[error("Inconsistência de domínio ou canal no lote de liquidação")]
    SettlementDomainMismatch,
    #[error("Nonce não estritamente monotônico: anterior {previous}, atual {current}")]
    NonMonotonicNonce { previous: u64, current: u64 },
    #[error("Valor acumulado decrescente ou excede o depósito máximo do canal")]
    InvalidCumulativeAmount,
    #[error("Resumo criptográfico do voucher de liquidação inválido")]
    InvalidSettlementDigest,
    #[error("Conjunto de validadores BFT inválido: {0}")]
    InvalidValidatorSet(String),
    #[error("Época ou identificador de cadeia divergente no certificado BFT")]
    BftDomainMismatch,
    #[error("Resumo do conjunto de validadores divergente")]
    ValidatorSetHashMismatch,
    #[error("Quórum BFT insuficiente (> 2/3 obrigatório): assinado {signed}, total {total}")]
    InsufficientBftQuorum { signed: u64, total: u64 },
    #[error("Voto duplicado ou inválido no certificado de quórum para validador {voter_id}")]
    InvalidBftVote { voter_id: String },
    #[error("Assinatura Ed25519 inválida para validador {voter_id}")]
    InvalidEd25519Signature { voter_id: String },
    #[error("Resumo do certificado de quórum divergente")]
    CertificateHashMismatch,
    #[error("Reivindicação de inferência inválida: {0}")]
    InvalidInferenceClaim(String),
    #[error("Rota de proveniência {route:?} não suportada ou desabilitada no guest zkVM (fail-closed): {reason}")]
    UnsupportedProvenanceRoute {
        route: GuestProvenanceRoute,
        reason: String,
    },
    #[error("Cotação Intel TDX DCAP inválida: {0}")]
    InvalidTdxQuote(String),
    #[error("Prova ZKML inválida: {0}")]
    InvalidZkmlProof(String),
    #[error("Erro de serialização CBOR canônica: {0}")]
    Serialization(String),
    #[error("Cabeçalho do journal público zkVM inválido: {0}")]
    InvalidJournalHeader(String),
}

// ============================================================================
// Shared Cryptographic & Canonical Encoding Helpers (matching arkhe-p2p-core)
// ============================================================================

pub fn hash_blake3(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// Calcula o resumo canônico **Keccak-256** (EVM `keccak256(...)`), utilizado para
/// `model_weights_cid_hash = keccak256(bytes(model_weights_cid))` em paridade estrita com
/// `contracts/p2p/InferenceAttestation.sol:151-153`.
pub fn hash_keccak256(data: &[u8]) -> [u8; 32] {
    Keccak256::digest(data).into()
}

pub fn hash_domain(domain: &str, data: &[u8]) -> [u8; 32] {
    let mut key_hasher = blake3::Hasher::new();
    key_hasher.update(b"ARKHE:DOMAIN_KEY:v1:");
    key_hasher.update(domain.as_bytes());
    let derived_key = *key_hasher.finalize().as_bytes();

    let mut hasher = blake3::Hasher::new_keyed(&derived_key);
    hasher.update(data);
    *hasher.finalize().as_bytes()
}

/// Canonical deterministic CBOR encoding matching `arkhe_core::to_canonical_cbor`.
pub fn to_canonical_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, GuestError> {
    let cbor_val =
        ciborium::Value::serialized(value).map_err(|e| GuestError::Serialization(e.to_string()))?;
    let mut out = Vec::new();
    encode_canonical_value(&cbor_val, &mut out)?;
    Ok(out)
}

fn encode_canonical_value(val: &ciborium::Value, out: &mut Vec<u8>) -> Result<(), GuestError> {
    match val {
        ciborium::Value::Integer(int) => {
            let n = i128::from(*int);
            if n >= 0 {
                let u = u64::try_from(n)
                    .map_err(|_| GuestError::Serialization("unsigned integer overflow".into()))?;
                encode_major_u64(0, u, out);
            } else {
                let i = i64::try_from(n)
                    .map_err(|_| GuestError::Serialization("negative integer underflow".into()))?;
                let enc = (-1i128 - i128::from(i)) as u64;
                encode_major_u64(1, enc, out);
            }
        }
        ciborium::Value::Bytes(bytes) => {
            encode_major_u64(2, bytes.len() as u64, out);
            out.extend_from_slice(bytes);
        }
        ciborium::Value::Text(text) => {
            encode_major_u64(3, text.len() as u64, out);
            out.extend_from_slice(text.as_bytes());
        }
        ciborium::Value::Array(items) => {
            encode_major_u64(4, items.len() as u64, out);
            for item in items {
                encode_canonical_value(item, out)?;
            }
        }
        ciborium::Value::Map(entries) => {
            let mut encoded_entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let mut kb = Vec::new();
                let mut vb = Vec::new();
                encode_canonical_value(k, &mut kb)?;
                encode_canonical_value(v, &mut vb)?;
                encoded_entries.push((kb, vb));
            }
            // RFC 8949 deterministic map key ordering: shortest encoded key first, then lexicographic.
            encoded_entries.sort_by(|(a, _), (b, _)| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
            for pair in encoded_entries.windows(2) {
                if pair[0].0 == pair[1].0 {
                    return Err(GuestError::Serialization("duplicate CBOR map key".into()));
                }
            }
            encode_major_u64(5, encoded_entries.len() as u64, out);
            for (kb, vb) in encoded_entries {
                out.extend_from_slice(&kb);
                out.extend_from_slice(&vb);
            }
        }
        ciborium::Value::Bool(false) => out.push(0xf4),
        ciborium::Value::Bool(true) => out.push(0xf5),
        ciborium::Value::Null => out.push(0xf6),
        _ => {
            return Err(GuestError::Serialization(
                "unsupported CBOR value in canonical encoder".into(),
            ));
        }
    }
    Ok(())
}

fn encode_major_u64(major: u8, val: u64, out: &mut Vec<u8>) {
    let prefix = major << 5;
    if val < 24 {
        out.push(prefix | (val as u8));
    } else if val <= u8::MAX as u64 {
        out.push(prefix | 24);
        out.push(val as u8);
    } else if val <= u16::MAX as u64 {
        out.push(prefix | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u32::MAX as u64 {
        out.push(prefix | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn abi_word_u64(v: u64) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[24..32].copy_from_slice(&v.to_be_bytes());
    word
}

fn abi_word_address(addr: &[u8; 20]) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..32].copy_from_slice(addr);
    word
}

fn abi_word_bool(b: bool) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[31] = u8::from(b);
    word
}

/// Cabeçalho ABI comum comprometido no prefixo de todo journal público emitido pelo `arkhe-zkvm-guest`.
///
/// Codificado em Solidity ABI como duas palavras de 32 bytes:
/// - palavra 0: `bytes32 workload_id`
/// - palavra 1: `uint64 abi_version` (big-endian nos últimos 8 bytes, com 24 bytes superiores zerados)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestJournalHeader {
    pub workload_id: [u8; 32],
    pub abi_version: u64,
}

impl GuestJournalHeader {
    /// Cria um cabeçalho vinculado ao `workload_id` informado e à [`ZKVM_JOURNAL_ABI_VERSION`] vigente.
    pub const fn new(workload_id: [u8; 32]) -> Self {
        Self {
            workload_id,
            abi_version: ZKVM_JOURNAL_ABI_VERSION,
        }
    }

    /// Codifica o cabeçalho no formato Solidity ABI (2 x 32 bytes = 64 bytes).
    pub fn abi_encode(&self) -> [u8; GUEST_JOURNAL_HEADER_ABI_LEN] {
        let mut out = [0u8; GUEST_JOURNAL_HEADER_ABI_LEN];
        out[0..32].copy_from_slice(&self.workload_id);
        out[32..64].copy_from_slice(&abi_word_u64(self.abi_version));
        out
    }

    /// Decodifica fail-closed o prefixo de 64 bytes de um journal Solidity ABI em [`GuestJournalHeader`].
    pub fn abi_decode_prefix(journal: &[u8]) -> Result<Self, GuestError> {
        if journal.len() < GUEST_JOURNAL_HEADER_ABI_LEN {
            return Err(GuestError::InvalidJournalHeader(format!(
                "journal truncado: {} bytes (mínimo {} bytes)",
                journal.len(),
                GUEST_JOURNAL_HEADER_ABI_LEN
            )));
        }
        let mut workload_id = [0u8; 32];
        workload_id.copy_from_slice(&journal[0..32]);
        if journal[32..56].iter().any(|&b| b != 0) {
            return Err(GuestError::InvalidJournalHeader(
                "bytes superiores da palavra ABI abi_version (uint64) não são zero".into(),
            ));
        }
        let mut version_bytes = [0u8; 8];
        version_bytes.copy_from_slice(&journal[56..64]);
        let abi_version = u64::from_be_bytes(version_bytes);
        Ok(Self {
            workload_id,
            abi_version,
        })
    }
}

// ============================================================================
// Program 1: ML-DSA-65 StreamingSettlement Batch Verification
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettlementVoucher {
    pub chain_id: u64,
    pub verifying_contract: [u8; 20],
    pub channel_id: [u8; 32],
    pub cumulative_amount: u64,
    pub nonce: u64,
    pub settlement_digest: [u8; 32],
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettlementBatchInput {
    pub chain_id: u64,
    pub verifying_contract: [u8; 20],
    pub channel_id: [u8; 32],
    pub sender_pubkey: Vec<u8>,
    pub expected_sender_pubkey_hash: [u8; 32],
    pub max_deposit: u64,
    pub vouchers: Vec<SettlementVoucher>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettlementPublicValues {
    pub header: GuestJournalHeader,
    pub chain_id: u64,
    pub verifying_contract: [u8; 20],
    pub channel_id: [u8; 32],
    pub sender_pubkey_hash: [u8; 32],
    pub cumulative_amount: u64,
    pub nonce: u64,
}

impl SettlementPublicValues {
    /// Tamanho exato em bytes do journal ABI-codificado (8 palavras de 32 bytes = 256 bytes).
    pub const ABI_ENCODED_LEN: usize = GUEST_JOURNAL_HEADER_ABI_LEN + 6 * 32;

    /// Codificação Solidity ABI alinhada a `PaymentChannel.SettlementPublicValues` (8 x 32 bytes).
    pub fn abi_encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ABI_ENCODED_LEN);
        out.extend_from_slice(&self.header.abi_encode());
        out.extend_from_slice(&abi_word_u64(self.chain_id));
        out.extend_from_slice(&abi_word_address(&self.verifying_contract));
        out.extend_from_slice(&self.channel_id);
        out.extend_from_slice(&self.sender_pubkey_hash);
        out.extend_from_slice(&abi_word_u64(self.cumulative_amount));
        out.extend_from_slice(&abi_word_u64(self.nonce));
        out
    }

    /// Decodifica um journal ABI de 256 bytes alinhado a `PaymentChannel.SettlementPublicValues`.
    pub fn abi_decode(bytes: &[u8]) -> Result<Self, GuestError> {
        if bytes.len() != Self::ABI_ENCODED_LEN {
            return Err(GuestError::InvalidJournalHeader(format!(
                "tamanho do journal ABI de liquidação inválido: esperado {} bytes, obtido {}",
                Self::ABI_ENCODED_LEN,
                bytes.len()
            )));
        }
        let header = GuestJournalHeader::abi_decode_prefix(bytes)?;
        let word = |idx: usize| -> &[u8] { &bytes[idx * 32..(idx + 1) * 32] };

        let chain_word = word(2);
        if chain_word[..24].iter().any(|&b| b != 0) {
            return Err(GuestError::InvalidJournalHeader(
                "palavra ABI chainId excede u64".into(),
            ));
        }
        let chain_id = u64::from_be_bytes(chain_word[24..32].try_into().unwrap());

        let contract_word = word(3);
        if contract_word[..12].iter().any(|&b| b != 0) {
            return Err(GuestError::InvalidJournalHeader(
                "palavra ABI verifyingContract possui padding não zerado".into(),
            ));
        }
        let mut verifying_contract = [0u8; 20];
        verifying_contract.copy_from_slice(&contract_word[12..32]);

        let mut channel_id = [0u8; 32];
        channel_id.copy_from_slice(word(4));

        let mut sender_pubkey_hash = [0u8; 32];
        sender_pubkey_hash.copy_from_slice(word(5));

        let amount_word = word(6);
        if amount_word[..24].iter().any(|&b| b != 0) {
            return Err(GuestError::InvalidJournalHeader(
                "palavra ABI cumulativeAmount excede u64".into(),
            ));
        }
        let cumulative_amount = u64::from_be_bytes(amount_word[24..32].try_into().unwrap());

        let nonce_word = word(7);
        if nonce_word[..24].iter().any(|&b| b != 0) {
            return Err(GuestError::InvalidJournalHeader(
                "palavra ABI nonce excede u64".into(),
            ));
        }
        let nonce = u64::from_be_bytes(nonce_word[24..32].try_into().unwrap());

        Ok(Self {
            header,
            chain_id,
            verifying_contract,
            channel_id,
            sender_pubkey_hash,
            cumulative_amount,
            nonce,
        })
    }
}

/// Reconstructs the exact canonical payload signed by `StreamingSettlement` in `payment.rs`.
pub fn settlement_canonical_payload(
    chain_id: u64,
    verifying_contract: &[u8; 20],
    channel_id: &[u8; 32],
    cumulative_amount: u64,
    nonce: u64,
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(SETTLEMENT_DOMAIN.len() + 8 + 20 + 32 + 8 + 8);
    payload.extend_from_slice(SETTLEMENT_DOMAIN);
    payload.extend_from_slice(&chain_id.to_be_bytes());
    payload.extend_from_slice(verifying_contract);
    payload.extend_from_slice(channel_id);
    payload.extend_from_slice(&cumulative_amount.to_be_bytes());
    payload.extend_from_slice(&nonce.to_be_bytes());
    payload
}

/// Verifies a batch of one or more ML-DSA-65 `StreamingSettlement` vouchers against the sender's
/// pinned BLAKE3 `sender_pubkey_hash` and outputs the final settlement public state.
pub fn verify_mldsa65_settlement_batch(
    input: &SettlementBatchInput,
) -> Result<SettlementPublicValues, GuestError> {
    if input.vouchers.is_empty() {
        return Err(GuestError::EmptySettlementBatch);
    }
    if input.sender_pubkey.len() != MLDSA65_PK_LEN {
        return Err(GuestError::InvalidSenderPubkey);
    }

    let computed_pk_hash = hash_blake3(&input.sender_pubkey);
    if computed_pk_hash != input.expected_sender_pubkey_hash {
        return Err(GuestError::InvalidSenderPubkey);
    }

    let ml_dsa_pk = MlDsa65PublicKey::from_bytes(&input.sender_pubkey)
        .map_err(|_| GuestError::InvalidSenderPubkey)?;

    let mut prev_nonce = 0u64;
    let mut prev_amount = 0u64;

    for voucher in &input.vouchers {
        if voucher.chain_id != input.chain_id
            || voucher.verifying_contract != input.verifying_contract
            || voucher.channel_id != input.channel_id
        {
            return Err(GuestError::SettlementDomainMismatch);
        }
        if voucher.nonce <= prev_nonce {
            return Err(GuestError::NonMonotonicNonce {
                previous: prev_nonce,
                current: voucher.nonce,
            });
        }
        if voucher.cumulative_amount < prev_amount || voucher.cumulative_amount > input.max_deposit
        {
            return Err(GuestError::InvalidCumulativeAmount);
        }

        let canonical = settlement_canonical_payload(
            voucher.chain_id,
            &voucher.verifying_contract,
            &voucher.channel_id,
            voucher.cumulative_amount,
            voucher.nonce,
        );
        let expected_digest = hash_blake3(&canonical);
        if voucher.settlement_digest != expected_digest {
            return Err(GuestError::InvalidSettlementDigest);
        }

        if voucher.signature.len() != MLDSA65_SIG_LEN
            || ml_dsa_pk
                .verify(&canonical, &voucher.signature, SETTLEMENT_FIPS204_CONTEXT)
                .is_err()
        {
            return Err(GuestError::InvalidMlDsa65Signature {
                nonce: voucher.nonce,
            });
        }

        prev_nonce = voucher.nonce;
        prev_amount = voucher.cumulative_amount;
    }

    Ok(SettlementPublicValues {
        header: GuestJournalHeader::new(SETTLEMENT_WORKLOAD_ID),
        chain_id: input.chain_id,
        verifying_contract: input.verifying_contract,
        channel_id: input.channel_id,
        sender_pubkey_hash: computed_pk_hash,
        cumulative_amount: prev_amount,
        nonce: prev_nonce,
    })
}

// ============================================================================
// Program 2: OpenCLAW Ed25519 BFT QuorumCertificate Verification
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestValidatorSet {
    pub chain_id: String,
    pub epoch: u64,
    pub byzantine_nodes: usize,
    pub validators: BTreeMap<String, [u8; 32]>,
    pub validator_set_hash: [u8; 32],
}

#[derive(Serialize)]
struct ValidatorSetHashPayload<'a> {
    chain_id: &'a str,
    epoch: u64,
    byzantine_nodes: usize,
    validators: &'a BTreeMap<String, [u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestBftVote {
    pub chain_id: String,
    pub epoch: u64,
    pub validator_set_hash: [u8; 32],
    pub voter_id: String,
    pub proposal_id: [u8; 32],
    pub approve: bool,
    pub round: u64,
    pub signature: Vec<u8>,
    /// Assinatura Ed25519 canônica sobre `CoreCertifiedVote` (`arkhe-consensus-core`),
    /// alinhada ao schema CBOR de `arkhe_openclaw::BftVote`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub consensus_core_signature: Vec<u8>,
}

#[derive(Serialize)]
struct VoteSigningPayload<'a> {
    chain_id: &'a str,
    epoch: u64,
    validator_set_hash: &'a [u8; 32],
    voter_id: &'a str,
    proposal_id: &'a [u8; 32],
    approve: bool,
    round: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestQuorumCertificate {
    pub chain_id: String,
    pub epoch: u64,
    pub validator_set_hash: [u8; 32],
    pub proposal_id: [u8; 32],
    pub round: u64,
    pub approve: bool,
    pub votes: Vec<GuestBftVote>,
    pub certificate_hash: [u8; 32],
}

#[derive(Serialize)]
struct QuorumCertificateHashPayload<'a> {
    chain_id: &'a str,
    epoch: u64,
    validator_set_hash: &'a [u8; 32],
    proposal_id: &'a [u8; 32],
    round: u64,
    approve: bool,
    votes: &'a [GuestBftVote],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BftQuorumInput {
    pub evm_chain_id: u64,
    pub governance_contract: [u8; 20],
    pub expected_validator_set_hash: [u8; 32],
    pub expected_epoch: u64,
    pub validator_set: GuestValidatorSet,
    pub certificate: GuestQuorumCertificate,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BftQuorumPublicValues {
    pub header: GuestJournalHeader,
    pub chain_id: u64,
    pub governance_contract: [u8; 20],
    pub validator_set_hash: [u8; 32],
    pub epoch: u64,
    pub proposal_id: [u8; 32],
    pub round: u64,
    pub approve: bool,
    pub signed_weight: u64,
    pub total_weight: u64,
    pub certificate_hash: [u8; 32],
}

impl BftQuorumPublicValues {
    /// Codificação Solidity ABI alinhada a `Governance.BftQuorumPublicValues` (12 x 32 bytes).
    pub fn abi_encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(GUEST_JOURNAL_HEADER_ABI_LEN + 10 * 32);
        out.extend_from_slice(&self.header.abi_encode());
        out.extend_from_slice(&abi_word_u64(self.chain_id));
        out.extend_from_slice(&abi_word_address(&self.governance_contract));
        out.extend_from_slice(&self.validator_set_hash);
        out.extend_from_slice(&abi_word_u64(self.epoch));
        out.extend_from_slice(&self.proposal_id);
        out.extend_from_slice(&abi_word_u64(self.round));
        out.extend_from_slice(&abi_word_bool(self.approve));
        out.extend_from_slice(&abi_word_u64(self.signed_weight));
        out.extend_from_slice(&abi_word_u64(self.total_weight));
        out.extend_from_slice(&self.certificate_hash);
        out
    }
}

pub fn compute_validator_set_hash(
    chain_id: &str,
    epoch: u64,
    byzantine_nodes: usize,
    validators: &BTreeMap<String, [u8; 32]>,
) -> Result<[u8; 32], GuestError> {
    let payload = ValidatorSetHashPayload {
        chain_id,
        epoch,
        byzantine_nodes,
        validators,
    };
    let encoded = to_canonical_cbor(&payload)?;
    Ok(hash_domain(VALIDATOR_SET_DOMAIN, &encoded))
}

pub fn compute_vote_signing_digest(vote: &GuestBftVote) -> Result<[u8; 32], GuestError> {
    let payload = VoteSigningPayload {
        chain_id: &vote.chain_id,
        epoch: vote.epoch,
        validator_set_hash: &vote.validator_set_hash,
        voter_id: &vote.voter_id,
        proposal_id: &vote.proposal_id,
        approve: vote.approve,
        round: vote.round,
    };
    let encoded = to_canonical_cbor(&payload)?;
    Ok(hash_domain(BFT_VOTE_DOMAIN, &encoded))
}

pub fn compute_quorum_certificate_hash(
    cert: &GuestQuorumCertificate,
) -> Result<[u8; 32], GuestError> {
    let payload = QuorumCertificateHashPayload {
        chain_id: &cert.chain_id,
        epoch: cert.epoch,
        validator_set_hash: &cert.validator_set_hash,
        proposal_id: &cert.proposal_id,
        round: cert.round,
        approve: cert.approve,
        votes: &cert.votes,
    };
    let encoded = to_canonical_cbor(&payload)?;
    Ok(hash_domain(QUORUM_CERTIFICATE_DOMAIN, &encoded))
}

/// Verifies an OpenCLAW Ed25519 BFT `QuorumCertificate` against the committed `ValidatorSet`
/// and enforces strict `> 2/3` quorum weight.
pub fn verify_openclaw_bft_quorum(
    input: &BftQuorumInput,
) -> Result<BftQuorumPublicValues, GuestError> {
    let vs = &input.validator_set;
    let cert = &input.certificate;

    let total_nodes = vs.validators.len();
    if total_nodes == 0 {
        return Err(GuestError::InvalidValidatorSet(
            "conjunto de validadores vazio".into(),
        ));
    }
    if vs
        .byzantine_nodes
        .checked_mul(3)
        .is_none_or(|b3| b3 >= total_nodes)
    {
        return Err(GuestError::InvalidValidatorSet(
            "limite bizantino excedido (3f >= n)".into(),
        ));
    }

    // Validate unique valid Ed25519 verifying keys in ValidatorSet.
    let mut seen_keys: HashMap<[u8; 32], &str> = HashMap::with_capacity(total_nodes);
    for (voter_id, key_bytes) in &vs.validators {
        VerifyingKey::from_bytes(key_bytes).map_err(|_| {
            GuestError::InvalidValidatorSet(format!("chave Ed25519 inválida para {voter_id}"))
        })?;
        if seen_keys.insert(*key_bytes, voter_id.as_str()).is_some() {
            return Err(GuestError::InvalidValidatorSet(format!(
                "chave Ed25519 duplicada para {voter_id}"
            )));
        }
    }

    let computed_vs_hash =
        compute_validator_set_hash(&vs.chain_id, vs.epoch, vs.byzantine_nodes, &vs.validators)?;
    if computed_vs_hash != vs.validator_set_hash
        || computed_vs_hash != input.expected_validator_set_hash
    {
        return Err(GuestError::ValidatorSetHashMismatch);
    }

    if vs.epoch != input.expected_epoch
        || cert.epoch != vs.epoch
        || cert.chain_id != vs.chain_id
        || cert.validator_set_hash != computed_vs_hash
    {
        return Err(GuestError::BftDomainMismatch);
    }

    let total_weight = total_nodes as u64;
    let signed_weight = cert.votes.len() as u64;
    // Enforce strict > 2/3 BFT quorum weight.
    if signed_weight
        .checked_mul(3)
        .is_none_or(|s3| s3 <= total_weight.saturating_mul(2))
    {
        return Err(GuestError::InsufficientBftQuorum {
            signed: signed_weight,
            total: total_weight,
        });
    }

    let mut seen_voters: HashSet<&str> = HashSet::with_capacity(cert.votes.len());
    for vote in &cert.votes {
        if vote.chain_id != vs.chain_id
            || vote.epoch != vs.epoch
            || vote.validator_set_hash != computed_vs_hash
            || vote.proposal_id != cert.proposal_id
            || vote.round != cert.round
            || vote.approve != cert.approve
        {
            return Err(GuestError::InvalidBftVote {
                voter_id: vote.voter_id.clone(),
            });
        }
        if !seen_voters.insert(vote.voter_id.as_str()) {
            return Err(GuestError::InvalidBftVote {
                voter_id: vote.voter_id.clone(),
            });
        }
        let key_bytes =
            vs.validators
                .get(&vote.voter_id)
                .ok_or_else(|| GuestError::InvalidBftVote {
                    voter_id: vote.voter_id.clone(),
                })?;
        let vk = VerifyingKey::from_bytes(key_bytes).map_err(|_| GuestError::InvalidBftVote {
            voter_id: vote.voter_id.clone(),
        })?;

        if vote.signature.len() != 64 {
            return Err(GuestError::InvalidEd25519Signature {
                voter_id: vote.voter_id.clone(),
            });
        }
        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&vote.signature);
        let sig = Ed25519Signature::from_bytes(&sig_bytes);

        let digest = compute_vote_signing_digest(vote)?;
        vk.verify_strict(&digest, &sig)
            .map_err(|_| GuestError::InvalidEd25519Signature {
                voter_id: vote.voter_id.clone(),
            })?;
    }

    let computed_cert_hash = compute_quorum_certificate_hash(cert)?;
    if computed_cert_hash != cert.certificate_hash {
        return Err(GuestError::CertificateHashMismatch);
    }

    Ok(BftQuorumPublicValues {
        header: GuestJournalHeader::new(BFT_QUORUM_WORKLOAD_ID),
        chain_id: input.evm_chain_id,
        governance_contract: input.governance_contract,
        validator_set_hash: computed_vs_hash,
        epoch: vs.epoch,
        proposal_id: cert.proposal_id,
        round: cert.round,
        approve: cert.approve,
        signed_weight,
        total_weight,
        certificate_hash: computed_cert_hash,
    })
}

// ============================================================================
// Program 3: Inference Attestation Claim Verification (AFiR / TDX / ZKML)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[repr(u8)]
pub enum GuestProvenanceRoute {
    AfirDefault = 0,
    TeeAccelerated = 1,
    ZkmlCertified = 2,
}

/// Colateral Intel TDX DCAP estruturado exigido para validação criptográfica em guest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TdxQuoteCollateralInput {
    /// Cadeia de certificados PCK (PEM ou DER) vinculada ao Intel Root CA fixado.
    pub pck_certificate_chain: Vec<u8>,
    /// Payload JSON de TCB Info assinado pela Intel.
    pub tcb_info: Vec<u8>,
    /// Assinatura criptográfica sobre `tcb_info`.
    pub tcb_info_signature: Vec<u8>,
    /// Payload JSON de QE Identity assinado pela Intel.
    pub qe_identity: Vec<u8>,
    /// Assinatura criptográfica sobre `qe_identity`.
    pub qe_identity_signature: Vec<u8>,
    /// Lista de revogação (CRL) do Root CA Intel.
    pub root_ca_crl: Vec<u8>,
    /// Lista de revogação (CRL) dos certificados PCK.
    pub pck_crl: Vec<u8>,
    /// Resumo BLAKE3 do certificado Intel Root CA fixado pela governança.
    pub pinned_intel_root_ca_digest: [u8; 32],
    /// Timestamp UNIX (segundos) de expiração do colateral TCB.
    pub collateral_not_after_unix_secs: u64,
    /// Timestamp UNIX (segundos) de referência para verificação de frescor do colateral.
    pub reference_time_unix_secs: u64,
}

/// Entrada estruturada de verificação ZKML com chave de verificação fixada e compromisso público.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZkmlVerificationInput {
    /// Identificador do sistema de prova (ex.: `"Halo2-KZG"`, `"RISC0-STARK"`).
    pub proof_system: String,
    /// Resumo BLAKE3 da chave de verificação fixada do circuito ZKML.
    pub verifying_key_digest: [u8; 32],
    /// Bytes serializados da chave de verificação do circuito ZKML.
    pub verifying_key_bytes: Vec<u8>,
    /// Compromisso canônico das entradas públicas vinculadas a `(chain_id, verifying_contract, inference_root, model_weights_cid_hash)`.
    pub public_inputs_commitment: [u8; 32],
}

/// Campos estruturados de um recibo AFiR v2 (`arkhe_afir::AfirReceipt`) para verificação
/// criptográfica determinística da assinatura ML-DSA-65 dentro do guest zkVM.
///
/// Contrato de entrada fechado (`#[serde(deny_unknown_fields)]`, alinhamento AACA F0.1):
/// - `version` deve ser [`AFIR_RECEIPT_VERSION`] (`2`).
/// - `nonce` não pode ser todo zerado.
/// - `keccak256(bytes(model_weights_cid))` deve coincidir com
///   [`InferenceClaimInput::model_weights_cid_hash`] (paridade estrita com
///   `contracts/p2p/InferenceAttestation.sol:151-153`).
/// - A assinatura ML-DSA-65 (`signature_or_evidence`) sob contexto FIPS 204
///   [`AFIR_INFERENCE_FIPS204_CONTEXT`] (`b"arkhe-afir-v2"`) é verificada sobre o payload
///   canônico `b"AFIR:RECEIPT:v2:"` emitido por `AfirSigner::issue_receipt`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AfirReceiptClaimInput {
    pub version: u8,
    pub session_id: String,
    pub sequence_number: u64,
    pub timestamp: u64,
    pub nonce: [u8; 16],
    pub model_weights_cid: String,
    pub input_digest: [u8; 32],
    pub output_digest: [u8; 32],
}

/// Contrato de entrada fechado (`#[serde(deny_unknown_fields)]`, alinhamento AACA F0.1) para
/// reivindicações de atestação de inferência verificadas pelo guest zkVM.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferenceClaimInput {
    pub chain_id: u64,
    pub verifying_contract: [u8; 20],
    pub inference_root: [u8; 32],
    /// Resumo canônico **Keccak-256** de `model_weights_cid` (`keccak256(bytes(model_weights_cid))`),
    /// em paridade estrita com `contracts/p2p/InferenceAttestation.sol:151-153`.
    pub model_weights_cid_hash: [u8; 32],
    pub provenance_route: GuestProvenanceRoute,
    pub proof_digest: [u8; 32],
    pub measurement_digest: [u8; 32],
    pub prover_pubkey: Vec<u8>,
    pub signature_or_evidence: Vec<u8>,
    #[serde(default)]
    pub afir_receipt: Option<AfirReceiptClaimInput>,
    #[serde(default)]
    pub tdx_collateral: Option<TdxQuoteCollateralInput>,
    #[serde(default)]
    pub zkml_input: Option<ZkmlVerificationInput>,
}

/// Valores públicos ABI-codificados emitidos no journal do guest zkVM para
/// `contracts/p2p/InferenceAttestation.sol`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferencePublicValues {
    pub header: GuestJournalHeader,
    pub chain_id: u64,
    pub verifying_contract: [u8; 20],
    pub inference_root: [u8; 32],
    /// Resumo canônico **Keccak-256** de `model_weights_cid` (`keccak256(bytes(model_weights_cid))`),
    /// verificado on-chain por `InferenceAttestation.sol:151-153` (`ModelWeightsCidMismatch`).
    pub model_weights_cid_hash: [u8; 32],
    pub provenance_route: GuestProvenanceRoute,
    pub proof_digest: [u8; 32],
    pub measurement_digest: [u8; 32],
    pub prover_pubkey_hash: [u8; 32],
}

impl InferencePublicValues {
    /// Tamanho exato em bytes do journal ABI-codificado (10 palavras de 32 bytes = 320 bytes).
    pub const ABI_ENCODED_LEN: usize = GUEST_JOURNAL_HEADER_ABI_LEN + 8 * 32;

    /// Codificação Solidity ABI alinhada a `InferenceAttestation.InferencePublicValues` (10 x 32 bytes).
    pub fn abi_encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ABI_ENCODED_LEN);
        out.extend_from_slice(&self.header.abi_encode());
        out.extend_from_slice(&abi_word_u64(self.chain_id));
        out.extend_from_slice(&abi_word_address(&self.verifying_contract));
        out.extend_from_slice(&self.inference_root);
        out.extend_from_slice(&self.model_weights_cid_hash);
        out.extend_from_slice(&abi_word_u64(self.provenance_route as u64));
        out.extend_from_slice(&self.proof_digest);
        out.extend_from_slice(&self.measurement_digest);
        out.extend_from_slice(&self.prover_pubkey_hash);
        out
    }

    /// Decodifica um journal ABI de 320 bytes alinhado a `InferenceAttestation.InferencePublicValues`.
    pub fn abi_decode(bytes: &[u8]) -> Result<Self, GuestError> {
        if bytes.len() != Self::ABI_ENCODED_LEN {
            return Err(GuestError::InvalidInferenceClaim(format!(
                "tamanho do journal ABI de inferência inválido: esperado {} bytes, obtido {}",
                Self::ABI_ENCODED_LEN,
                bytes.len()
            )));
        }
        let header = GuestJournalHeader::abi_decode_prefix(bytes)?;
        let word = |idx: usize| -> &[u8] { &bytes[idx * 32..(idx + 1) * 32] };

        let chain_word = word(2);
        if chain_word[..24].iter().any(|&b| b != 0) {
            return Err(GuestError::InvalidInferenceClaim(
                "palavra ABI chainId excede u64".into(),
            ));
        }
        let chain_id = u64::from_be_bytes(chain_word[24..32].try_into().unwrap());

        let contract_word = word(3);
        if contract_word[..12].iter().any(|&b| b != 0) {
            return Err(GuestError::InvalidInferenceClaim(
                "palavra ABI verifyingContract possui padding não zerado".into(),
            ));
        }
        let mut verifying_contract = [0u8; 20];
        verifying_contract.copy_from_slice(&contract_word[12..32]);

        let mut inference_root = [0u8; 32];
        inference_root.copy_from_slice(word(4));
        let mut model_weights_cid_hash = [0u8; 32];
        model_weights_cid_hash.copy_from_slice(word(5));

        let route_word = word(6);
        if route_word[..31].iter().any(|&b| b != 0) {
            return Err(GuestError::InvalidInferenceClaim(
                "palavra ABI provenanceRoute possui padding não zerado".into(),
            ));
        }
        let provenance_route = match route_word[31] {
            0 => GuestProvenanceRoute::AfirDefault,
            1 => GuestProvenanceRoute::TeeAccelerated,
            2 => GuestProvenanceRoute::ZkmlCertified,
            other => {
                return Err(GuestError::InvalidInferenceClaim(format!(
                    "valor de provenanceRoute desconhecido no journal ABI: {other}"
                )));
            }
        };

        let mut proof_digest = [0u8; 32];
        proof_digest.copy_from_slice(word(7));
        let mut measurement_digest = [0u8; 32];
        measurement_digest.copy_from_slice(word(8));
        let mut prover_pubkey_hash = [0u8; 32];
        prover_pubkey_hash.copy_from_slice(word(9));

        Ok(Self {
            header,
            chain_id,
            verifying_contract,
            inference_root,
            model_weights_cid_hash,
            provenance_route,
            proof_digest,
            measurement_digest,
            prover_pubkey_hash,
        })
    }
}

fn put_u32_be_field(
    out: &mut Vec<u8>,
    field_name: &'static str,
    field: &[u8],
) -> Result<(), GuestError> {
    let len = u32::try_from(field.len()).map_err(|_| {
        GuestError::InvalidInferenceClaim(format!(
            "campo `{field_name}` do recibo AFiR v2 excede o comprimento máximo u32"
        ))
    })?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(field);
    Ok(())
}

/// Constrói o payload binário canônico assinado de um recibo AFiR v2 (`b"AFIR:RECEIPT:v2:"`),
/// byte-a-byte idêntico a `arkhe_afir::AfirReceipt::compute_signing_payload`.
pub fn afir_receipt_v2_signing_payload(
    receipt: &AfirReceiptClaimInput,
    inference_root: &[u8; 32],
    prover_pubkey: &[u8],
) -> Result<Vec<u8>, GuestError> {
    let mut data = Vec::with_capacity(
        AFIR_RECEIPT_V2_DOMAIN.len()
            + 4
            + receipt.session_id.len()
            + 8
            + 8
            + 16
            + 4
            + receipt.model_weights_cid.len()
            + 32
            + 32
            + 32
            + 4
            + prover_pubkey.len(),
    );
    data.extend_from_slice(AFIR_RECEIPT_V2_DOMAIN);
    put_u32_be_field(&mut data, "session_id", receipt.session_id.as_bytes())?;
    data.extend_from_slice(&receipt.sequence_number.to_be_bytes());
    data.extend_from_slice(&receipt.timestamp.to_be_bytes());
    data.extend_from_slice(&receipt.nonce);
    put_u32_be_field(
        &mut data,
        "model_weights_cid",
        receipt.model_weights_cid.as_bytes(),
    )?;
    data.extend_from_slice(&receipt.input_digest);
    data.extend_from_slice(&receipt.output_digest);
    data.extend_from_slice(inference_root);
    put_u32_be_field(&mut data, "signer_public_key", prover_pubkey)?;
    Ok(data)
}

/// Deriva o `report_data` canônico de 64 bytes esperado em cotações Intel TDX DCAP,
/// vinculando `(chain_id, verifying_contract, inference_root, model_weights_cid_hash)`
/// para impedir ataques de replay entre cadeias ou contratos.
pub fn tdx_report_data_commitment(
    chain_id: u64,
    verifying_contract: &[u8; 20],
    inference_root: &[u8; 32],
    model_weights_cid_hash: &[u8; 32],
) -> [u8; 64] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(TDX_REPORT_DATA_DOMAIN);
    hasher.update(&chain_id.to_be_bytes());
    hasher.update(verifying_contract);
    hasher.update(inference_root);
    hasher.update(model_weights_cid_hash);
    let mut out = [0u8; 64];
    hasher.finalize_xof().fill(&mut out);
    out
}

/// Deriva o compromisso canônico de 32 bytes das entradas públicas ZKML,
/// vinculando `(chain_id, verifying_contract, inference_root, model_weights_cid_hash)`.
pub fn zkml_public_inputs_commitment(
    chain_id: u64,
    verifying_contract: &[u8; 20],
    inference_root: &[u8; 32],
    model_weights_cid_hash: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ZKML_PUBLIC_INPUTS_DOMAIN);
    hasher.update(&chain_id.to_be_bytes());
    hasher.update(verifying_contract);
    hasher.update(inference_root);
    hasher.update(model_weights_cid_hash);
    *hasher.finalize().as_bytes()
}

pub fn verify_inference_claim(
    input: &InferenceClaimInput,
) -> Result<InferencePublicValues, GuestError> {
    if input.chain_id == 0 || input.verifying_contract == [0u8; 20] {
        return Err(GuestError::InvalidInferenceClaim(
            "chain_id ou verifying_contract zerado na reivindicação de inferência".into(),
        ));
    }
    if input.inference_root == [0u8; 32] || input.proof_digest == [0u8; 32] {
        return Err(GuestError::InvalidInferenceClaim(
            "raiz de inferência ou resumo de prova vazio".into(),
        ));
    }
    if input.prover_pubkey.is_empty() {
        return Err(GuestError::InvalidInferenceClaim(
            "chave pública do provador ausente".into(),
        ));
    }

    match input.provenance_route {
        GuestProvenanceRoute::AfirDefault => {
            if input.prover_pubkey.len() != MLDSA65_PK_LEN
                || input.signature_or_evidence.len() != MLDSA65_SIG_LEN
            {
                return Err(GuestError::InvalidInferenceClaim(
                    "tamanho inválido de chave ou assinatura ML-DSA-65 para AFiR".into(),
                ));
            }
            if hash_blake3(&input.signature_or_evidence) != input.proof_digest {
                return Err(GuestError::InvalidInferenceClaim(
                    "proof_digest diverge do resumo BLAKE3 da assinatura ML-DSA-65 do recibo AFiR"
                        .into(),
                ));
            }
            let receipt = input.afir_receipt.as_ref().ok_or_else(|| {
                GuestError::InvalidInferenceClaim(
                    "campos estruturados do recibo AFiR v2 (`afir_receipt`) ausentes".into(),
                )
            })?;
            if receipt.version != AFIR_RECEIPT_VERSION {
                return Err(GuestError::InvalidInferenceClaim(format!(
                    "versão de recibo AFiR não suportada: esperado {}, obtido {}",
                    AFIR_RECEIPT_VERSION, receipt.version
                )));
            }
            if receipt.nonce == [0u8; 16] {
                return Err(GuestError::InvalidInferenceClaim(
                    "nonce do recibo AFiR v2 não pode ser composto apenas por zeros".into(),
                ));
            }
            if receipt.model_weights_cid.is_empty() {
                return Err(GuestError::InvalidInferenceClaim(
                    "model_weights_cid do recibo AFiR v2 não pode ser vazio".into(),
                ));
            }
            let expected_cid_hash = hash_keccak256(receipt.model_weights_cid.as_bytes());
            if input.model_weights_cid_hash != expected_cid_hash {
                return Err(GuestError::InvalidInferenceClaim(
                    "model_weights_cid_hash diverge de keccak256(bytes(model_weights_cid))".into(),
                ));
            }
            let pk = MlDsa65PublicKey::from_bytes(&input.prover_pubkey).map_err(|_| {
                GuestError::InvalidInferenceClaim("chave pública ML-DSA-65 malformada".into())
            })?;
            let payload = afir_receipt_v2_signing_payload(
                receipt,
                &input.inference_root,
                &input.prover_pubkey,
            )?;
            if pk
                .verify(
                    &payload,
                    &input.signature_or_evidence,
                    AFIR_INFERENCE_FIPS204_CONTEXT,
                )
                .is_err()
            {
                return Err(GuestError::InvalidInferenceClaim(
                    "assinatura ML-DSA-65 do recibo AFiR v2 falhou".into(),
                ));
            }
        }
        GuestProvenanceRoute::TeeAccelerated => {
            verify_tdx_claim(input)?;
        }
        GuestProvenanceRoute::ZkmlCertified => {
            verify_zkml_claim(input)?;
        }
    }

    Ok(InferencePublicValues {
        header: GuestJournalHeader::new(INFERENCE_CLAIM_WORKLOAD_ID),
        chain_id: input.chain_id,
        verifying_contract: input.verifying_contract,
        inference_root: input.inference_root,
        model_weights_cid_hash: input.model_weights_cid_hash,
        provenance_route: input.provenance_route,
        proof_digest: input.proof_digest,
        measurement_digest: input.measurement_digest,
        prover_pubkey_hash: hash_blake3(&input.prover_pubkey),
    })
}

fn verify_tdx_claim(input: &InferenceClaimInput) -> Result<(), GuestError> {
    if input.measurement_digest == [0u8; 32] {
        return Err(GuestError::InvalidTdxQuote(
            "medição MRTD Intel TDX ausente ou zerada".into(),
        ));
    }
    if input.signature_or_evidence.is_empty()
        || hash_blake3(&input.signature_or_evidence) != input.proof_digest
    {
        return Err(GuestError::InvalidTdxQuote(
            "cotação Intel TDX ausente ou com resumo BLAKE3 divergente".into(),
        ));
    }

    let collateral = input.tdx_collateral.as_ref().ok_or_else(|| {
        GuestError::InvalidTdxQuote("colateral Intel TDX DCAP estruturado ausente".into())
    })?;
    if collateral.pinned_intel_root_ca_digest == [0u8; 32] {
        return Err(GuestError::InvalidTdxQuote(
            "Intel Root CA não fixado no colateral TDX".into(),
        ));
    }
    if collateral.pck_certificate_chain.is_empty()
        || collateral.tcb_info.is_empty()
        || collateral.tcb_info_signature.is_empty()
        || collateral.qe_identity.is_empty()
        || collateral.qe_identity_signature.is_empty()
    {
        return Err(GuestError::InvalidTdxQuote(
            "colateral PCK/TCB/QE Intel TDX incompleto".into(),
        ));
    }
    if collateral.collateral_not_after_unix_secs == 0
        || collateral.reference_time_unix_secs == 0
        || collateral.reference_time_unix_secs >= collateral.collateral_not_after_unix_secs
    {
        return Err(GuestError::InvalidTdxQuote(
            "colateral TCB Intel TDX expirado ou sem janela de validade válida".into(),
        ));
    }

    let quote = &input.signature_or_evidence;
    if quote.len() < TDX_DCAP_MIN_QUOTE_LEN + 4 {
        return Err(GuestError::InvalidTdxQuote(
            "cotação Intel TDX DCAP truncada abaixo do tamanho mínimo v4 (636 bytes)".into(),
        ));
    }

    let version = u16::from_le_bytes([quote[0], quote[1]]);
    if version != TDX_DCAP_QUOTE_VERSION_4 {
        return Err(GuestError::InvalidTdxQuote(format!(
            "versão de cotação DCAP não suportada: {version} (esperado {TDX_DCAP_QUOTE_VERSION_4})"
        )));
    }
    let att_key_type = u16::from_le_bytes([quote[2], quote[3]]);
    if att_key_type != TDX_DCAP_ATT_KEY_TYPE_ECDSA_P256 {
        return Err(GuestError::InvalidTdxQuote(format!(
            "tipo de chave de atestação DCAP inválido: {att_key_type} (esperado {TDX_DCAP_ATT_KEY_TYPE_ECDSA_P256})"
        )));
    }
    let tee_type = u32::from_le_bytes([quote[4], quote[5], quote[6], quote[7]]);
    if tee_type != TDX_DCAP_TEE_TYPE_TDX {
        return Err(GuestError::InvalidTdxQuote(format!(
            "tipo TEE da cotação DCAP não é Intel TDX: 0x{tee_type:08x}"
        )));
    }

    let auth_data_len = u32::from_le_bytes([
        quote[TDX_DCAP_MIN_QUOTE_LEN],
        quote[TDX_DCAP_MIN_QUOTE_LEN + 1],
        quote[TDX_DCAP_MIN_QUOTE_LEN + 2],
        quote[TDX_DCAP_MIN_QUOTE_LEN + 3],
    ]) as usize;
    let total_required = (TDX_DCAP_MIN_QUOTE_LEN + 4).checked_add(auth_data_len);
    if auth_data_len == 0 || total_required.is_none_or(|req| quote.len() < req) {
        return Err(GuestError::InvalidTdxQuote(
            "seção de dados de autenticação ECDSA/PCK da cotação TDX ausente ou truncada".into(),
        ));
    }

    let mrtd = &quote[TDX_DCAP_MRTD_OFFSET..TDX_DCAP_MRTD_OFFSET + TDX_DCAP_MRTD_LEN];
    if mrtd.iter().all(|&b| b == 0) || hash_blake3(mrtd) != input.measurement_digest {
        return Err(GuestError::InvalidTdxQuote(
            "MRTD extraído da cotação Intel TDX diverge do measurement_digest declarado".into(),
        ));
    }

    let report_data =
        &quote[TDX_DCAP_REPORT_DATA_OFFSET..TDX_DCAP_REPORT_DATA_OFFSET + TDX_DCAP_REPORT_DATA_LEN];
    let expected_report_data = tdx_report_data_commitment(
        input.chain_id,
        &input.verifying_contract,
        &input.inference_root,
        &input.model_weights_cid_hash,
    );
    if report_data != expected_report_data.as_slice() {
        return Err(GuestError::InvalidTdxQuote(
            "report_data da cotação TDX não vincula (chain_id, verifying_contract, inference_root, model_weights_cid_hash)".into(),
        ));
    }

    // Fail-closed: a verificação criptográfica completa da assinatura ECDSA e da cadeia PCK
    // contra o Intel Root CA fixado ainda não está habilitada no guest zkVM até a validação
    // em hardware TDX real (p2p/docs/TDX_HARDWARE_VALIDATION_CHECKLIST.md).
    Err(GuestError::UnsupportedProvenanceRoute {
        route: GuestProvenanceRoute::TeeAccelerated,
        reason: "verificação criptográfica completa ECDSA/PCK Intel TDX DCAP no guest zkVM está desabilitada até a conclusão da validação em hardware TDX real (p2p/docs/TDX_HARDWARE_VALIDATION_CHECKLIST.md)".into(),
    })
}

fn verify_zkml_claim(input: &InferenceClaimInput) -> Result<(), GuestError> {
    if input.signature_or_evidence.is_empty()
        || hash_blake3(&input.signature_or_evidence) != input.proof_digest
    {
        return Err(GuestError::InvalidZkmlProof(
            "prova ZKML ausente ou com resumo BLAKE3 divergente".into(),
        ));
    }

    let zkml = input.zkml_input.as_ref().ok_or_else(|| {
        GuestError::InvalidZkmlProof(
            "entrada estruturada de chave de verificação e entradas públicas ZKML ausente".into(),
        )
    })?;
    if zkml.proof_system.trim().is_empty() {
        return Err(GuestError::InvalidZkmlProof(
            "sistema de prova ZKML não informado".into(),
        ));
    }
    if zkml.verifying_key_digest == [0u8; 32] || zkml.verifying_key_bytes.is_empty() {
        return Err(GuestError::InvalidZkmlProof(
            "chave de verificação fixada do circuito ZKML ausente".into(),
        ));
    }
    if hash_blake3(&zkml.verifying_key_bytes) != zkml.verifying_key_digest {
        return Err(GuestError::InvalidZkmlProof(
            "chave de verificação ZKML diverge do verifying_key_digest fixado".into(),
        ));
    }

    let expected_commitment = zkml_public_inputs_commitment(
        input.chain_id,
        &input.verifying_contract,
        &input.inference_root,
        &input.model_weights_cid_hash,
    );
    if zkml.public_inputs_commitment != expected_commitment {
        return Err(GuestError::InvalidZkmlProof(
            "compromisso de entradas públicas ZKML não vincula (chain_id, verifying_contract, inference_root, model_weights_cid_hash)".into(),
        ));
    }

    // Fail-closed: nenhum verificador criptográfico SNARK/STARK ZKML auditado está habilitado
    // para produção dentro do guest zkVM.
    Err(GuestError::UnsupportedProvenanceRoute {
        route: GuestProvenanceRoute::ZkmlCertified,
        reason: "verificador criptográfico SNARK/STARK ZKML embutido no guest zkVM não está habilitado para produção".into(),
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::large_enum_variant)]
pub enum GuestRequest {
    SettlementBatch(SettlementBatchInput),
    BftQuorum(BftQuorumInput),
    InferenceClaim(InferenceClaimInput),
}

pub fn execute_guest_request(request: &GuestRequest) -> Result<Vec<u8>, GuestError> {
    match request {
        GuestRequest::SettlementBatch(input) => {
            Ok(verify_mldsa65_settlement_batch(input)?.abi_encode())
        }
        GuestRequest::BftQuorum(input) => Ok(verify_openclaw_bft_quorum(input)?.abi_encode()),
        GuestRequest::InferenceClaim(input) => Ok(verify_inference_claim(input)?.abi_encode()),
    }
}

use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::ChainError;
use crate::ethereum::{post_json_authenticated, post_json_with_config, RpcAuth};
use arkhe_verify_core::anchor_attestation::{AnchorAttestation, AnchorChain, AnchorTrustPolicy};

pub const BTC_OP_RETURN_LEN: usize = 37;
const PREFIX: &[u8; 5] = b"ARKHE";

/// Upper bound on raw Bitcoin transaction size accepted by offline SPV verification.
pub const MAX_BITCOIN_TX_BYTES: usize = 100 * 1024;
/// Upper bound on Merkle inclusion branch depth (2^32 transactions per block).
pub const MAX_MERKLE_BRANCH_DEPTH: usize = 32;
/// Upper bound on Bitcoin header chain length to bound CPU and memory during verification.
pub const MAX_HEADER_CHAIN_DEPTH: usize = 256;
/// Código de erro `ChainError::BitcoinProof` para taxa (`fee`) ausente, não finita ou negativa.
pub const BITCOIN_ERR_MISSING_OR_INVALID_FEE: &str = "missing_or_invalid_fee";
/// Bitcoin mainnet and testnet minimum proof-of-work limit (`nBits` difficulty 1: `0x1d00ffff`).
pub const POW_LIMIT_BITS_MAINNET: u32 = 0x1d00_ffff;
/// Bitcoin regtest proof-of-work limit (`0x207fffff`), forbidden in production policies.
#[cfg(any(test, feature = "test-utils"))]
const POW_LIMIT_BITS_REGTEST: u32 = 0x207f_ffff;
/// Work contributed by a single difficulty-1 block (`floor(2^256 / (target(0x1d00ffff) + 1))`).
const MIN_MAINNET_BLOCK_WORK: u128 = 0x1_0001_0001;

pub fn btc_op_return(state_root: &[u8; 32]) -> [u8; 37] {
    let mut out = [0u8; BTC_OP_RETURN_LEN];
    out[..5].copy_from_slice(PREFIX);
    out[5..].copy_from_slice(state_root);
    out
}

/// Accept only this crate's anchor: 37 bytes, `ARKHE` followed by `state_root`.
/// Any other length or prefix is rejected. This does not broadcast.
pub fn check_btc_op_return(bytes: &[u8], state_root: &[u8; 32]) -> Result<[u8; 37], ChainError> {
    let expected = btc_op_return(state_root);
    if bytes != expected {
        return Err(ChainError::InvalidAnchorPrefix);
    }
    Ok(expected)
}

/// Double-SHA256 as used by Bitcoin transaction IDs, Merkle trees, and block headers.
pub fn double_sha256(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    let second = Sha256::digest(first);
    second.into()
}

/// Compute a Bitcoin Merkle root from a transaction hash (internal byte order),
/// its sibling branch, and its 0-based index within the block.
pub fn compute_btc_merkle_root(
    txid: [u8; 32],
    branch: &[[u8; 32]],
    mut index: u32,
) -> Result<[u8; 32], ChainError> {
    if branch.len() > MAX_MERKLE_BRANCH_DEPTH {
        return Err(ChainError::BitcoinProof("merkle_branch_too_deep"));
    }
    let mut current = txid;
    for sibling in branch {
        let mut combined = [0u8; 64];
        if index & 1 == 0 {
            combined[..32].copy_from_slice(&current);
            combined[32..].copy_from_slice(sibling);
        } else {
            combined[..32].copy_from_slice(sibling);
            combined[32..].copy_from_slice(&current);
        }
        current = double_sha256(&combined);
        index >>= 1;
    }
    if index != 0 {
        return Err(ChainError::BitcoinProof("tx_index_out_of_range"));
    }
    Ok(current)
}

/// Build a Merkle inclusion branch for `tx_index` from the list of internal-order txids in a block.
pub fn build_btc_merkle_branch(
    txids: &[[u8; 32]],
    tx_index: usize,
) -> Result<Vec<[u8; 32]>, ChainError> {
    if txids.is_empty() || tx_index >= txids.len() {
        return Err(ChainError::BitcoinProof("tx_index_out_of_range"));
    }
    let mut level = txids.to_vec();
    let mut idx = tx_index;
    let mut branch = Vec::new();
    while level.len() > 1 {
        if branch.len() >= MAX_MERKLE_BRANCH_DEPTH {
            return Err(ChainError::BitcoinProof("merkle_branch_too_deep"));
        }
        let sibling_idx = if idx.is_multiple_of(2) {
            if idx + 1 < level.len() {
                idx + 1
            } else {
                idx
            }
        } else {
            idx - 1
        };
        branch.push(level[sibling_idx]);
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 64];
            combined[..32].copy_from_slice(&left);
            combined[32..].copy_from_slice(&right);
            next.push(double_sha256(&combined));
        }
        level = next;
        idx /= 2;
    }
    Ok(branch)
}

/// Decode Bitcoin compact PoW target (`nBits`) into a 32-byte big-endian target.
fn compact_bits_to_target_be(bits: u32) -> Result<[u8; 32], ChainError> {
    let exponent = (bits >> 24) as usize;
    let mantissa = bits & 0x007f_ffff;
    // Reject zero target, negative sign bit, or overflow past 256 bits.
    if mantissa == 0 || (bits & 0x0080_0000) != 0 || exponent == 0 || exponent > 32 {
        return Err(ChainError::BitcoinProof("invalid_pow_bits"));
    }
    let mut target = [0u8; 32];
    if exponent <= 3 {
        let shifted = mantissa >> (8 * (3 - exponent));
        target[29] = ((shifted >> 16) & 0xff) as u8;
        target[30] = ((shifted >> 8) & 0xff) as u8;
        target[31] = (shifted & 0xff) as u8;
    } else {
        let start = 32 - exponent;
        if start + 3 > 32 {
            return Err(ChainError::BitcoinProof("invalid_pow_bits"));
        }
        target[start] = ((mantissa >> 16) & 0xff) as u8;
        target[start + 1] = ((mantissa >> 8) & 0xff) as u8;
        target[start + 2] = (mantissa & 0xff) as u8;
    }
    Ok(target)
}

fn verify_header_pow(
    header: &[u8; 80],
    max_target_be: &[u8; 32],
) -> Result<([u8; 32], [u64; 4]), ChainError> {
    let bits = u32::from_le_bytes(
        header[72..76]
            .try_into()
            .map_err(|_| ChainError::BitcoinProof("invalid_header"))?,
    );
    let target_be = compact_bits_to_target_be(bits)?;
    if target_be > *max_target_be {
        return Err(ChainError::BitcoinProof("pow_difficulty_below_floor"));
    }
    let hash_le = double_sha256(header);
    let mut hash_be = hash_le;
    hash_be.reverse();
    if hash_be > target_be {
        return Err(ChainError::BitcoinProof("pow_target_not_met"));
    }
    Ok((hash_le, block_work_u256(&target_be)))
}

fn be32_to_u256(bytes: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_be_bytes(bytes[24..32].try_into().expect("8 bytes")),
        u64::from_be_bytes(bytes[16..24].try_into().expect("8 bytes")),
        u64::from_be_bytes(bytes[8..16].try_into().expect("8 bytes")),
        u64::from_be_bytes(bytes[0..8].try_into().expect("8 bytes")),
    ]
}

fn u128_to_u256(value: u128) -> [u64; 4] {
    [value as u64, (value >> 64) as u64, 0, 0]
}

fn u256_add_saturating(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let sum = (a[i] as u128) + (b[i] as u128) + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
    }
    if carry != 0 {
        [u64::MAX; 4]
    } else {
        out
    }
}

fn u256_ge(a: [u64; 4], b: [u64; 4]) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

fn u256_sub(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut borrow = 0u128;
    for i in 0..4 {
        let ai = a[i] as u128;
        let bi = (b[i] as u128) + borrow;
        if ai >= bi {
            out[i] = (ai - bi) as u64;
            borrow = 0;
        } else {
            out[i] = ((1u128 << 64) + ai - bi) as u64;
            borrow = 1;
        }
    }
    out
}

fn u256_div(num: [u64; 4], den: [u64; 4]) -> [u64; 4] {
    let mut quot = [0u64; 4];
    let mut rem = [0u64; 4];
    for bit in (0..256).rev() {
        // rem <<= 1
        rem[3] = (rem[3] << 1) | (rem[2] >> 63);
        rem[2] = (rem[2] << 1) | (rem[1] >> 63);
        rem[1] = (rem[1] << 1) | (rem[0] >> 63);
        rem[0] <<= 1;
        let num_bit = (num[bit / 64] >> (bit % 64)) & 1;
        rem[0] |= num_bit;
        if u256_ge(rem, den) {
            rem = u256_sub(rem, den);
            quot[bit / 64] |= 1u64 << (bit % 64);
        }
    }
    quot
}

/// Exact Bitcoin Core block work `floor(2^256 / (target + 1))` = `(~target / (target + 1)) + 1`.
fn block_work_u256(target_be: &[u8; 32]) -> [u64; 4] {
    let target = be32_to_u256(target_be);
    let not_target = [!target[0], !target[1], !target[2], !target[3]];
    let target_plus_one = u256_add_saturating(target, [1, 0, 0, 0]);
    u256_add_saturating(u256_div(not_target, target_plus_one), [1, 0, 0, 0])
}

/// Consensus trust policy enforced during offline Bitcoin SPV verification.
///
/// Requires a pinned non-zero checkpoint block hash (`headers[0].prev_block_hash`),
/// a maximum allowed compact `nBits` PoW target floor, a minimum cumulative chainwork
/// threshold, and a minimum confirmation depth. Production constructors always reject
/// regtest difficulty (`0x207fffff`) and unpinned zero checkpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinChainPolicy {
    /// Pinned trusted checkpoint block hash (internal byte order).
    #[serde(with = "serde_hex32")]
    pub checkpoint_hash: [u8; 32],
    /// Maximum allowed compact `nBits` PoW target (higher target = lower difficulty).
    pub max_target_bits: u32,
    /// Minimum cumulative chainwork required across all verified headers.
    pub min_chainwork: u128,
    /// Minimum confirmation depth required for SPV verification.
    pub min_confirmations: u32,
    /// Internal test-only override allowing regtest difficulty (`0x207fffff`).
    /// Never deserialized from external input; production binaries always keep this `false`.
    #[serde(skip)]
    allow_regtest: bool,
}

impl BitcoinChainPolicy {
    /// Construct a validated production Bitcoin SPV policy.
    /// Rejects zero checkpoints, regtest or above-limit targets (`> 0x1d00ffff`),
    /// zero chainwork thresholds, and out-of-bounds confirmation depths.
    pub fn new(
        checkpoint_hash: [u8; 32],
        max_target_bits: u32,
        min_chainwork: u128,
        min_confirmations: u32,
    ) -> Result<Self, ChainError> {
        let policy = Self {
            checkpoint_hash,
            max_target_bits,
            min_chainwork,
            min_confirmations,
            allow_regtest: false,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Standard Bitcoin mainnet SPV policy anchored at `checkpoint_hash`.
    pub fn mainnet(checkpoint_hash: [u8; 32], min_confirmations: u32) -> Result<Self, ChainError> {
        Self::new(
            checkpoint_hash,
            POW_LIMIT_BITS_MAINNET,
            MIN_MAINNET_BLOCK_WORK.saturating_mul(min_confirmations as u128),
            min_confirmations,
        )
    }

    /// Standard Bitcoin testnet SPV policy anchored at `checkpoint_hash`.
    /// Rejects regtest difficulty (`0x207fffff`) and unpinned checkpoints.
    pub fn testnet(checkpoint_hash: [u8; 32], min_confirmations: u32) -> Result<Self, ChainError> {
        Self::new(
            checkpoint_hash,
            POW_LIMIT_BITS_MAINNET,
            MIN_MAINNET_BLOCK_WORK.saturating_mul(min_confirmations as u128),
            min_confirmations,
        )
    }

    /// Test-only regtest SPV policy permitting `0x207fffff` headers while still enforcing
    /// pinned checkpoint linkage and cumulative chainwork.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn regtest_for_tests(
        checkpoint_hash: [u8; 32],
        min_confirmations: u32,
        min_chainwork: u128,
    ) -> Self {
        Self {
            checkpoint_hash,
            max_target_bits: POW_LIMIT_BITS_REGTEST,
            min_chainwork,
            min_confirmations,
            allow_regtest: true,
        }
    }

    /// Validate policy invariants and return the decoded maximum allowed big-endian PoW target.
    pub fn validate(&self) -> Result<[u8; 32], ChainError> {
        if self.checkpoint_hash == [0u8; 32] {
            return Err(ChainError::BitcoinProof("unpinned_checkpoint"));
        }
        if self.min_confirmations == 0 {
            return Err(ChainError::BitcoinProof("min_confirmations_zero"));
        }
        if self.min_confirmations as usize > MAX_HEADER_CHAIN_DEPTH {
            return Err(ChainError::BitcoinProof("header_chain_out_of_bounds"));
        }
        if self.min_chainwork == 0 {
            return Err(ChainError::BitcoinProof("invalid_chainwork_threshold"));
        }
        let max_target_be = compact_bits_to_target_be(self.max_target_bits)?;
        if !self.allow_regtest {
            let pow_limit_be = compact_bits_to_target_be(POW_LIMIT_BITS_MAINNET)?;
            if max_target_be > pow_limit_be {
                return Err(ChainError::BitcoinProof("pow_difficulty_below_floor"));
            }
        }
        Ok(max_target_be)
    }
}

/// Environment variables carrying raw Bitcoin private keys or WIF strings that are
/// strictly forbidden in custody Bitcoin broadcasting.
pub const FORBIDDEN_BITCOIN_PRIVKEY_ENV_VARS: &[&str] = &[
    "BITCOIN_PRIVATE_KEY",
    "BTC_PRIVATE_KEY",
    "BTC_WIF",
    "ARKHE_BTC_WIF",
    "ARKHE_BITCOIN_PRIVKEY_HEX",
    "ARKHE_BITCOIN_SEED_HEX",
];

/// Fail closed if any raw Bitcoin private key environment variable is present.
pub fn validate_bitcoin_custody_env<F>(env_lookup: F) -> Result<(), ChainError>
where
    F: Fn(&str) -> Option<String>,
{
    for var in FORBIDDEN_BITCOIN_PRIVKEY_ENV_VARS {
        if let Some(val) = env_lookup(var) {
            if !val.trim().is_empty() {
                return Err(ChainError::BitcoinProof("forbidden_raw_privkey_env"));
            }
        }
    }
    Ok(())
}

/// Strict policy guardrails enforced before signing or broadcasting any Bitcoin `OP_RETURN` anchor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinBroadcastPolicy {
    /// Maximum allowed fee rate in sat/vB (strict cap).
    pub max_fee_rate_sat_vb: u64,
    /// Maximum allowed absolute transaction fee in satoshis (strict cap).
    pub max_total_fee_sats: u64,
    /// Signal BIP 125 Replace-By-Fee (`replaceable: true`).
    pub enable_rbf: bool,
    /// Lock selected UTXOs via Bitcoin Core `lockUnspents` to prevent concurrent double-spend.
    pub lock_utxos: bool,
    /// Minimum confirmation depth required for SPV verification.
    pub min_confirmations: u32,
    /// Confirmation target (in blocks) passed to `estimatesmartfee`.
    pub confirm_target_blocks: u32,
}

impl Default for BitcoinBroadcastPolicy {
    fn default() -> Self {
        Self {
            max_fee_rate_sat_vb: 50,
            max_total_fee_sats: 25_000,
            enable_rbf: true,
            lock_utxos: true,
            min_confirmations: 1,
            confirm_target_blocks: 6,
        }
    }
}

/// Isolated external PSBT / HSM signer boundary. Never reads raw private keys from env vars.
pub trait PsbtSigner: Send + Sync {
    fn sign_psbt(&self, psbt_base64: &str) -> Result<String, ChainError>;
}

/// Authenticated HTTP/HTTPS client to an isolated external HSM/PSBT signing service.
#[derive(Debug, Clone)]
pub struct HttpPsbtHsmSigner {
    pub endpoint: String,
    pub auth: Option<RpcAuth>,
    pub custom_root_ca_pem: Option<Vec<u8>>,
}

impl HttpPsbtHsmSigner {
    pub fn new(endpoint: impl Into<String>, bearer_token: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            auth: Some(RpcAuth::Bearer(bearer_token.into())),
            custom_root_ca_pem: None,
        }
    }
}

impl PsbtSigner for HttpPsbtHsmSigner {
    fn sign_psbt(&self, psbt_base64: &str) -> Result<String, ChainError> {
        let body = serde_json::json!({ "psbt": psbt_base64 }).to_string();
        let raw = post_json_with_config(
            &self.endpoint,
            &body,
            self.auth.as_ref(),
            self.custom_root_ca_pem.as_deref(),
        )?;
        let value: serde_json::Value =
            serde_json::from_str(&raw).map_err(|_| ChainError::BitcoinProof("invalid_hsm_psbt"))?;
        value
            .get("psbt")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .ok_or(ChainError::BitcoinProof("invalid_hsm_psbt"))
    }
}

mod serde_hex_vec {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(bytes))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        hex::decode(s).map_err(serde::de::Error::custom)
    }
}

mod serde_hex32 {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(bytes: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(bytes))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let s = String::deserialize(d)?;
        let raw = hex::decode(s).map_err(serde::de::Error::custom)?;
        raw.try_into()
            .map_err(|_| serde::de::Error::custom("expected 32 bytes"))
    }
}

mod serde_hex32_vec {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(items: &[[u8; 32]], s: S) -> Result<S::Ok, S::Error> {
        let hexes: Vec<String> = items.iter().map(hex::encode).collect();
        serde::Serialize::serialize(&hexes, s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<[u8; 32]>, D::Error> {
        let hexes: Vec<String> = Vec::deserialize(d)?;
        hexes
            .into_iter()
            .map(|h| {
                let raw = hex::decode(h).map_err(serde::de::Error::custom)?;
                raw.try_into()
                    .map_err(|_| serde::de::Error::custom("expected 32 bytes"))
            })
            .collect()
    }
}

mod serde_headers_vec {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(items: &[[u8; 80]], s: S) -> Result<S::Ok, S::Error> {
        let hexes: Vec<String> = items.iter().map(hex::encode).collect();
        serde::Serialize::serialize(&hexes, s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<[u8; 80]>, D::Error> {
        let hexes: Vec<String> = Vec::deserialize(d)?;
        hexes
            .into_iter()
            .map(|h| {
                let raw = hex::decode(h).map_err(serde::de::Error::custom)?;
                raw.try_into()
                    .map_err(|_| serde::de::Error::custom("expected 80-byte header"))
            })
            .collect()
    }
}

/// Offline SPV inclusion proof for an `ARKHE` Bitcoin `OP_RETURN` anchor transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorProof {
    #[serde(with = "serde_hex_vec")]
    pub raw_tx: Vec<u8>,
    /// Internal byte-order double-SHA256 of `raw_tx`.
    #[serde(with = "serde_hex32")]
    pub txid: [u8; 32],
    #[serde(with = "serde_hex32_vec")]
    pub merkle_branch: Vec<[u8; 32]>,
    pub tx_index: u32,
    /// Chained 80-byte Bitcoin block headers starting with the block containing `txid`.
    #[serde(with = "serde_headers_vec")]
    pub headers: Vec<[u8; 80]>,
    pub confirmations: u32,
}

impl AnchorProof {
    /// Display-order (big-endian) Bitcoin transaction ID hex string.
    pub fn txid_display_hex(&self) -> String {
        let mut display = self.txid;
        display.reverse();
        hex::encode(display)
    }
    /// Verify the `OP_RETURN` payload, transaction ID, Merkle inclusion branch, pinned
    /// checkpoint linkage, header chain continuity, proof-of-work difficulty floor,
    /// cumulative chainwork threshold, and minimum confirmation depth offline.
    pub fn verify(
        &self,
        state_root: &[u8; 32],
        policy: &BitcoinChainPolicy,
    ) -> Result<(), ChainError> {
        let max_target_be = policy.validate()?;
        if self.raw_tx.is_empty() || self.raw_tx.len() > MAX_BITCOIN_TX_BYTES {
            return Err(ChainError::BitcoinProof("tx_size_out_of_bounds"));
        }
        if self.merkle_branch.len() > MAX_MERKLE_BRANCH_DEPTH {
            return Err(ChainError::BitcoinProof("merkle_branch_too_deep"));
        }
        if self.headers.is_empty() || self.headers.len() > MAX_HEADER_CHAIN_DEPTH {
            return Err(ChainError::BitcoinProof("header_chain_out_of_bounds"));
        }
        if self.confirmations < policy.min_confirmations
            || self.headers.len() < policy.min_confirmations as usize
            || self.headers.len() as u32 != self.confirmations
        {
            return Err(ChainError::BitcoinProof("insufficient_confirmations"));
        }

        // Verify the exact OP_RETURN script (`OP_RETURN` 0x6a + `OP_PUSHBYTES_37` 0x25 + 37-byte payload).
        let payload = btc_op_return(state_root);
        let mut expected_script = [0u8; 2 + BTC_OP_RETURN_LEN];
        expected_script[0] = 0x6a;
        expected_script[1] = BTC_OP_RETURN_LEN as u8;
        expected_script[2..].copy_from_slice(&payload);
        if !self
            .raw_tx
            .windows(expected_script.len())
            .any(|w| w == expected_script)
        {
            return Err(ChainError::InvalidAnchorPrefix);
        }

        // Verify transaction ID matches raw transaction bytes.
        let computed_txid = double_sha256(&self.raw_tx);
        if computed_txid != self.txid {
            return Err(ChainError::BitcoinProof("txid_mismatch"));
        }

        // Verify Merkle inclusion against the first header's merkle_root (bytes 36..68).
        let merkle_root = compute_btc_merkle_root(self.txid, &self.merkle_branch, self.tx_index)?;
        if self.headers[0][36..68] != merkle_root {
            return Err(ChainError::BitcoinProof("merkle_root_mismatch"));
        }

        // Enforce pinned checkpoint linkage on the anchor block's parent hash (bytes 4..36).
        if self.headers[0][4..36] != policy.checkpoint_hash {
            return Err(ChainError::BitcoinProof("checkpoint_mismatch"));
        }

        // Verify PoW difficulty floor, target satisfaction, prev_block_hash continuity,
        // and cumulative chainwork across the entire header chain.
        let (mut prev_hash, mut total_work) = verify_header_pow(&self.headers[0], &max_target_be)?;
        for header in &self.headers[1..] {
            if header[4..36] != prev_hash {
                return Err(ChainError::BitcoinProof("header_chain_broken"));
            }
            let (hash, work) = verify_header_pow(header, &max_target_be)?;
            prev_hash = hash;
            total_work = u256_add_saturating(total_work, work);
        }

        let required_work = u128_to_u256(policy.min_chainwork);
        if !u256_ge(total_work, required_work) {
            return Err(ChainError::BitcoinProof("insufficient_chainwork"));
        }

        Ok(())
    }
}

/// Transport responsible for broadcasting a 37-byte `ARKHE` `OP_RETURN` anchor transaction
/// to Bitcoin and returning an offline-verifiable SPV [`AnchorProof`].
pub trait BitcoinAnchorTransport {
    fn broadcast_op_return(
        &self,
        op_return: &[u8; BTC_OP_RETURN_LEN],
        min_confirmations: u32,
    ) -> Result<AnchorProof, ChainError>;
}

/// Explicit offline opt-in transport that performs no network I/O and fails closed.
#[derive(Debug, Default, Clone, Copy)]
pub struct AbsentBitcoinTransport;

impl BitcoinAnchorTransport for AbsentBitcoinTransport {
    fn broadcast_op_return(
        &self,
        _op_return: &[u8; BTC_OP_RETURN_LEN],
        _min_confirmations: u32,
    ) -> Result<AnchorProof, ChainError> {
        Err(ChainError::RpcAbsent)
    }
}

/// Bitcoin Core JSON-RPC transport supporting bearer, basic, or API-key authentication and
/// optional custom TLS root CA certificates.
#[derive(Debug, Clone)]
pub struct HttpBitcoinRpc {
    pub endpoint: String,
    pub auth: Option<RpcAuth>,
    pub custom_root_ca_pem: Option<Vec<u8>>,
}

impl HttpBitcoinRpc {
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            auth: None,
            custom_root_ca_pem: None,
        }
    }

    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        self.auth = Some(RpcAuth::Bearer(token.into()));
        self
    }

    pub fn with_basic_auth(mut self, username: &str, password: &str) -> Self {
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
        self.auth = Some(RpcAuth::ApiKey {
            header: "Authorization".to_string(),
            value: format!("Basic {encoded}"),
        });
        self
    }

    pub fn with_api_key(mut self, header: impl Into<String>, value: impl Into<String>) -> Self {
        self.auth = Some(RpcAuth::ApiKey {
            header: header.into(),
            value: value.into(),
        });
        self
    }

    pub fn with_root_ca_pem(mut self, pem: Vec<u8>) -> Self {
        self.custom_root_ca_pem = Some(pem);
        self
    }

    /// Broadcast a 37-byte `ARKHE` `OP_RETURN` commitment using strict fee caps,
    /// UTXO locking (`lockUnspents`), BIP 125 RBF signaling, and an isolated PSBT/HSM signer.
    pub fn broadcast_op_return_with_policy(
        &self,
        op_return: &[u8; BTC_OP_RETURN_LEN],
        policy: &BitcoinBroadcastPolicy,
        psbt_signer: &dyn PsbtSigner,
    ) -> Result<AnchorProof, ChainError> {
        if &op_return[..5] != PREFIX {
            return Err(ChainError::InvalidAnchorPrefix);
        }
        if policy.min_confirmations == 0
            || policy.min_confirmations as usize > MAX_HEADER_CHAIN_DEPTH
        {
            return Err(ChainError::BitcoinProof("header_chain_out_of_bounds"));
        }
        if policy.max_fee_rate_sat_vb == 0 || policy.max_total_fee_sats == 0 {
            return Err(ChainError::BitcoinProof("invalid_fee_policy"));
        }

        // 1. Estimate fee rate via `estimatesmartfee` and enforce strict sat/vB cap.
        let fee_est = self.rpc(
            "estimatesmartfee",
            serde_json::json!([policy.confirm_target_blocks.max(1)]),
        )?;
        let fee_rate_sat_vb =
            if let Some(btc_per_kvb) = fee_est.get("feerate").and_then(|v| v.as_f64()) {
                if !btc_per_kvb.is_finite() || btc_per_kvb <= 0.0 {
                    return Err(ChainError::BitcoinProof("invalid_fee_estimate"));
                }
                // 1 BTC/kvB == 100_000 sat/vB
                let sat_vb = (btc_per_kvb * 100_000.0).ceil() as u64;
                if sat_vb > policy.max_fee_rate_sat_vb {
                    return Err(ChainError::BitcoinProof("fee_rate_cap_exceeded"));
                }
                sat_vb.max(1)
            } else {
                // Regtest nodes often return no feerate estimate; fall back to 1 sat/vB within cap.
                1u64.min(policy.max_fee_rate_sat_vb)
            };

        // 2. Construct funded PSBT with RBF + UTXO locking enabled.
        let data_hex = hex::encode(op_return);
        let funded_psbt = self.rpc(
            "walletcreatefundedpsbt",
            serde_json::json!([
                [],
                [{"data": data_hex}],
                0,
                {
                    "replaceable": policy.enable_rbf,
                    "lockUnspents": policy.lock_utxos,
                    "fee_rate": fee_rate_sat_vb
                }
            ]),
        )?;
        let fee_btc = funded_psbt
            .get("fee")
            .and_then(|v| v.as_f64())
            .ok_or(ChainError::BitcoinProof("missing_psbt_fee"))?;
        if !fee_btc.is_finite() || fee_btc < 0.0 {
            return Err(ChainError::BitcoinProof("invalid_psbt_fee"));
        }
        let fee_sats = (fee_btc * 100_000_000.0).round() as u64;
        if fee_sats > policy.max_total_fee_sats {
            return Err(ChainError::BitcoinProof("total_fee_cap_exceeded"));
        }
        let psbt_b64 = funded_psbt
            .get("psbt")
            .and_then(|v| v.as_str())
            .ok_or(ChainError::RpcUnavailable)?;

        // 3. Sign PSBT via isolated external PSBT/HSM signer (zero raw keys in this process).
        let signed_psbt = psbt_signer.sign_psbt(psbt_b64)?;

        // 4. Finalize PSBT and extract raw signed transaction hex.
        let finalized = self.rpc("finalizepsbt", serde_json::json!([signed_psbt, true]))?;
        if !finalized
            .get("complete")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            return Err(ChainError::BitcoinProof("incomplete_signature"));
        }
        let signed_hex = finalized
            .get("hex")
            .and_then(|v| v.as_str())
            .ok_or(ChainError::RpcUnavailable)?;
        let raw_tx =
            hex::decode(signed_hex).map_err(|_| ChainError::BitcoinProof("invalid_tx_hex"))?;
        if raw_tx.is_empty() || raw_tx.len() > MAX_BITCOIN_TX_BYTES {
            return Err(ChainError::BitcoinProof("tx_size_out_of_bounds"));
        }

        // 5. Broadcast and assemble SPV confirmation proof.
        let txid_hex = self
            .rpc("sendrawtransaction", serde_json::json!([signed_hex]))?
            .as_str()
            .ok_or(ChainError::RpcUnavailable)?
            .to_string();
        let txid = decode_display_hash32(&txid_hex)?;
        self.collect_spv_proof(&txid_hex, txid, raw_tx, policy.min_confirmations)
    }

    /// Emite um bump BIP 125 Replace-By-Fee via `psbtbumpfee` para uma transação de
    /// ancoragem pendente, aplicando `policy.max_fee_rate_sat_vb` e
    /// `policy.max_total_fee_sats` antes da assinatura via [`PsbtSigner`] e do broadcast
    /// (`finalizepsbt` + `sendrawtransaction`).
    ///
    /// Retorna `ChainError::BitcoinProof(BITCOIN_ERR_MISSING_OR_INVALID_FEE)` quando `fee`
    /// está ausente, não é finito ou é negativo, e `ChainError::BitcoinProof("total_fee_cap_exceeded")`
    /// quando ultrapassa `policy.max_total_fee_sats`.
    pub fn bump_rbf_transaction(
        &self,
        txid_display_hex: &str,
        new_fee_rate_sat_vb: u64,
        policy: &BitcoinBroadcastPolicy,
        signer: &dyn PsbtSigner,
    ) -> Result<String, ChainError> {
        if !policy.enable_rbf {
            return Err(ChainError::BitcoinProof("rbf_disabled"));
        }
        if new_fee_rate_sat_vb == 0 || new_fee_rate_sat_vb > policy.max_fee_rate_sat_vb {
            return Err(ChainError::BitcoinProof("fee_rate_cap_exceeded"));
        }

        // 1. Constrói PSBT de substituição sem assinar nem transmitir (`psbtbumpfee`).
        let res = self.rpc(
            "psbtbumpfee",
            serde_json::json!([
                txid_display_hex,
                { "fee_rate": new_fee_rate_sat_vb }
            ]),
        )?;

        // 2. Valida obrigatoriamente `fee` (finito, >= 0, <= max_total_fee_sats) antes de assinar.
        let _new_fee_sats = validate_rbf_fee_sats(
            res.get("fee").and_then(|v| v.as_f64()),
            policy.max_total_fee_sats,
        )?;
        let psbt_b64 = res
            .get("psbt")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or(ChainError::RpcUnavailable)?;

        // 3. Assina o PSBT via assinador externo isolado (HSM/PSBT).
        let signed_psbt = signer.sign_psbt(psbt_b64)?;

        // 4. Finaliza o PSBT e extrai o hex da transação assinada.
        let finalized = self.rpc("finalizepsbt", serde_json::json!([signed_psbt, true]))?;
        if !finalized
            .get("complete")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            return Err(ChainError::BitcoinProof("incomplete_signature"));
        }
        let signed_hex = finalized
            .get("hex")
            .and_then(|v| v.as_str())
            .ok_or(ChainError::RpcUnavailable)?;
        let raw_tx =
            hex::decode(signed_hex).map_err(|_| ChainError::BitcoinProof("invalid_tx_hex"))?;
        if raw_tx.is_empty() || raw_tx.len() > MAX_BITCOIN_TX_BYTES {
            return Err(ChainError::BitcoinProof("tx_size_out_of_bounds"));
        }

        // 5. Transmite a transação finalizada e retorna o novo txid.
        let txid_hex = self
            .rpc("sendrawtransaction", serde_json::json!([signed_hex]))?
            .as_str()
            .ok_or(ChainError::RpcUnavailable)?
            .to_string();
        let _ = decode_display_hash32(&txid_hex)?;
        Ok(txid_hex)
    }

    fn collect_spv_proof(
        &self,
        txid_hex: &str,
        txid: [u8; 32],
        raw_tx: Vec<u8>,
        min_confirmations: u32,
    ) -> Result<AnchorProof, ChainError> {
        let tx_info = self.rpc("getrawtransaction", serde_json::json!([txid_hex, true]))?;
        let blockhash = tx_info
            .get("blockhash")
            .and_then(|v| v.as_str())
            .ok_or(ChainError::BitcoinProof("unconfirmed_transaction"))?
            .to_string();
        let confirmations = tx_info
            .get("confirmations")
            .and_then(|v| v.as_u64())
            .ok_or(ChainError::BitcoinProof("insufficient_confirmations"))?
            as u32;
        if confirmations < min_confirmations {
            return Err(ChainError::BitcoinProof("insufficient_confirmations"));
        }

        let block = self.rpc("getblock", serde_json::json!([blockhash, 1]))?;
        let tx_list = block
            .get("tx")
            .and_then(|v| v.as_array())
            .ok_or(ChainError::BitcoinProof("missing_block_txs"))?;
        let mut txids = Vec::with_capacity(tx_list.len());
        let mut tx_index = None;
        for (idx, item) in tx_list.iter().enumerate() {
            let item_hex = item
                .as_str()
                .ok_or(ChainError::BitcoinProof("invalid_hash_hex"))?;
            let decoded = decode_display_hash32(item_hex)?;
            if decoded == txid {
                tx_index = Some(idx);
            }
            txids.push(decoded);
        }
        let tx_index = tx_index.ok_or(ChainError::BitcoinProof("tx_not_in_block"))?;
        let merkle_branch = build_btc_merkle_branch(&txids, tx_index)?;

        let target_headers = confirmations.min(MAX_HEADER_CHAIN_DEPTH as u32) as usize;
        let mut headers = Vec::with_capacity(target_headers);
        let mut current_hash = blockhash;
        for step in 0..target_headers {
            let header_hex = self
                .rpc("getblockheader", serde_json::json!([current_hash, false]))?
                .as_str()
                .ok_or(ChainError::BitcoinProof("invalid_header"))?
                .to_string();
            let header_bytes: [u8; 80] = hex::decode(header_hex)
                .map_err(|_| ChainError::BitcoinProof("invalid_header"))?
                .try_into()
                .map_err(|_| ChainError::BitcoinProof("invalid_header"))?;
            headers.push(header_bytes);
            if step + 1 < target_headers {
                let header_meta =
                    self.rpc("getblockheader", serde_json::json!([current_hash, true]))?;
                current_hash = header_meta
                    .get("nextblockhash")
                    .and_then(|v| v.as_str())
                    .ok_or(ChainError::BitcoinProof("header_chain_broken"))?
                    .to_string();
            }
        }

        Ok(AnchorProof {
            raw_tx,
            txid,
            merkle_branch,
            tx_index: u32::try_from(tx_index)
                .map_err(|_| ChainError::BitcoinProof("tx_index_out_of_range"))?,
            confirmations: headers.len() as u32,
            headers,
        })
    }

    fn rpc(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, ChainError> {
        let body = serde_json::json!({
            "jsonrpc": "1.0",
            "id": "arkhe",
            "method": method,
            "params": params,
        })
        .to_string();
        let raw = post_json_with_config(
            &self.endpoint,
            &body,
            self.auth.as_ref(),
            self.custom_root_ca_pem.as_deref(),
        )
        .map_err(|err| match err {
            ChainError::GatewayAuth => ChainError::RpcAuth,
            other => other,
        })?;
        let value: serde_json::Value =
            serde_json::from_str(&raw).map_err(|_| ChainError::RpcUnavailable)?;
        if value.get("error").is_some_and(|err| !err.is_null()) {
            return Err(ChainError::RpcUnavailable);
        }
        value
            .get("result")
            .cloned()
            .ok_or(ChainError::RpcUnavailable)
    }
}

fn decode_display_hash32(hex_str: &str) -> Result<[u8; 32], ChainError> {
    let raw = hex::decode(hex_str).map_err(|_| ChainError::BitcoinProof("invalid_hash_hex"))?;
    let mut bytes: [u8; 32] = raw
        .try_into()
        .map_err(|_| ChainError::BitcoinProof("invalid_hash_length"))?;
    bytes.reverse();
    Ok(bytes)
}

impl BitcoinAnchorTransport for HttpBitcoinRpc {
    fn broadcast_op_return(
        &self,
        op_return: &[u8; BTC_OP_RETURN_LEN],
        min_confirmations: u32,
    ) -> Result<AnchorProof, ChainError> {
        if min_confirmations == 0 || min_confirmations as usize > MAX_HEADER_CHAIN_DEPTH {
            return Err(ChainError::BitcoinProof("header_chain_out_of_bounds"));
        }
        let data_hex = hex::encode(op_return);
        let unsigned_hex = self
            .rpc(
                "createrawtransaction",
                serde_json::json!([[], [{"data": data_hex}]]),
            )?
            .as_str()
            .ok_or(ChainError::RpcUnavailable)?
            .to_string();

        let funded = self.rpc("fundrawtransaction", serde_json::json!([unsigned_hex]))?;
        let funded_hex = funded
            .get("hex")
            .and_then(|v| v.as_str())
            .ok_or(ChainError::RpcUnavailable)?;

        let signed = self.rpc(
            "signrawtransactionwithwallet",
            serde_json::json!([funded_hex]),
        )?;
        if !signed
            .get("complete")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            return Err(ChainError::BitcoinProof("incomplete_signature"));
        }
        let signed_hex = signed
            .get("hex")
            .and_then(|v| v.as_str())
            .ok_or(ChainError::RpcUnavailable)?;
        let raw_tx =
            hex::decode(signed_hex).map_err(|_| ChainError::BitcoinProof("invalid_tx_hex"))?;
        if raw_tx.is_empty() || raw_tx.len() > MAX_BITCOIN_TX_BYTES {
            return Err(ChainError::BitcoinProof("tx_size_out_of_bounds"));
        }

        let txid_hex = self
            .rpc("sendrawtransaction", serde_json::json!([signed_hex]))?
            .as_str()
            .ok_or(ChainError::RpcUnavailable)?
            .to_string();
        let txid = decode_display_hash32(&txid_hex)?;

        let tx_info = self.rpc("getrawtransaction", serde_json::json!([txid_hex, true]))?;
        let blockhash = tx_info
            .get("blockhash")
            .and_then(|v| v.as_str())
            .ok_or(ChainError::BitcoinProof("unconfirmed_transaction"))?
            .to_string();
        let confirmations = tx_info
            .get("confirmations")
            .and_then(|v| v.as_u64())
            .ok_or(ChainError::BitcoinProof("insufficient_confirmations"))?
            as u32;
        if confirmations < min_confirmations {
            return Err(ChainError::BitcoinProof("insufficient_confirmations"));
        }

        let block = self.rpc("getblock", serde_json::json!([blockhash, 1]))?;
        let tx_list = block
            .get("tx")
            .and_then(|v| v.as_array())
            .ok_or(ChainError::BitcoinProof("missing_block_txs"))?;
        let mut txids = Vec::with_capacity(tx_list.len());
        let mut tx_index = None;
        for (idx, item) in tx_list.iter().enumerate() {
            let item_hex = item
                .as_str()
                .ok_or(ChainError::BitcoinProof("invalid_hash_hex"))?;
            let decoded = decode_display_hash32(item_hex)?;
            if decoded == txid {
                tx_index = Some(idx);
            }
            txids.push(decoded);
        }
        let tx_index = tx_index.ok_or(ChainError::BitcoinProof("tx_not_in_block"))?;
        let merkle_branch = build_btc_merkle_branch(&txids, tx_index)?;

        let target_headers = confirmations.min(MAX_HEADER_CHAIN_DEPTH as u32) as usize;
        let mut headers = Vec::with_capacity(target_headers);
        let mut current_hash = blockhash;
        for step in 0..target_headers {
            let header_hex = self
                .rpc("getblockheader", serde_json::json!([current_hash, false]))?
                .as_str()
                .ok_or(ChainError::BitcoinProof("invalid_header"))?
                .to_string();
            let header_bytes: [u8; 80] = hex::decode(header_hex)
                .map_err(|_| ChainError::BitcoinProof("invalid_header"))?
                .try_into()
                .map_err(|_| ChainError::BitcoinProof("invalid_header"))?;
            headers.push(header_bytes);
            if step + 1 < target_headers {
                let header_meta =
                    self.rpc("getblockheader", serde_json::json!([current_hash, true]))?;
                current_hash = header_meta
                    .get("nextblockhash")
                    .and_then(|v| v.as_str())
                    .ok_or(ChainError::BitcoinProof("header_chain_broken"))?
                    .to_string();
            }
        }

        Ok(AnchorProof {
            raw_tx,
            txid,
            merkle_branch,
            tx_index: u32::try_from(tx_index)
                .map_err(|_| ChainError::BitcoinProof("tx_index_out_of_range"))?,
            confirmations: headers.len() as u32,
            headers,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorPlan {
    pub op_return: [u8; 37],
    pub evm_contract_address: String,
    /// Verdadeiro somente após submissão e verificação offline da prova/atestação.
    pub broadcast: bool,
    /// Atestação k-of-n verificada offline retornada pelo gateway de ancoragem.
    pub attestation: Option<AnchorAttestation>,
    /// Prova SPV verificada offline de inclusão Bitcoin `OP_RETURN` (quando transmitido via Bitcoin L1).
    pub proof: Option<AnchorProof>,
}

/// Cliente do gateway unificado de ancoragem (`arkhe-anchor-gateway`).
pub trait AnchorGatewayClient {
    fn submit_anchor(&self, plan: &AnchorPlan) -> Result<AnchorAttestation, ChainError>;
}

/// Cliente HTTP/HTTPS autenticado com token Bearer para o `arkhe-anchor-gateway`.
#[derive(Debug, Clone)]
pub struct HttpAnchorGatewayClient {
    pub endpoint: String,
    pub bearer_token: String,
    pub chain: AnchorChain,
    pub chain_id: String,
    pub raw_tx_hex: Option<String>,
}

impl AnchorGatewayClient for HttpAnchorGatewayClient {
    fn submit_anchor(&self, plan: &AnchorPlan) -> Result<AnchorAttestation, ChainError> {
        if self.bearer_token.trim().is_empty() {
            return Err(ChainError::GatewayAuth);
        }
        let payload_digest = hex::encode(&plan.op_return[5..]);
        let body = match self.chain {
            AnchorChain::Bitcoin => serde_json::json!({
                "chain": "bitcoin",
                "chain_id": self.chain_id,
                "payload_digest": payload_digest,
                "raw_tx_hex": self.raw_tx_hex,
            }),
            AnchorChain::Ethereum => serde_json::json!({
                "chain": "ethereum",
                "chain_id": self.chain_id,
                "payload_digest": payload_digest,
                "raw_tx_hex": self.raw_tx_hex,
                "contract_address": plan.evm_contract_address,
            }),
            AnchorChain::Solana => serde_json::json!({
                "chain": "solana",
                "chain_id": self.chain_id,
                "payload_digest": payload_digest,
                "raw_tx_base64": self.raw_tx_hex,
            }),
        };
        let raw = post_json_authenticated(
            &self.endpoint,
            &body.to_string(),
            Some(self.bearer_token.as_str()),
        )
        .map_err(|err| match err {
            ChainError::RpcAuth => ChainError::GatewayAuth,
            other => other,
        })?;
        serde_json::from_str(&raw).map_err(|_| ChainError::AnchorAttestation("malformed"))
    }
}

#[derive(Debug, Clone)]
pub struct AnchorPublisher {
    pub evm_contract_address: String,
}

impl AnchorPublisher {
    /// Build an unbroadcasted anchor plan for local/offline inspection.
    pub fn plan(&self, state_root: &[u8; 32]) -> Result<AnchorPlan, ChainError> {
        if !evm_address(&self.evm_contract_address) {
            return Err(ChainError::AnchorAddress);
        }
        let op_return = check_btc_op_return(&btc_op_return(state_root), state_root)?;
        Ok(AnchorPlan {
            op_return,
            evm_contract_address: self.evm_contract_address.clone(),
            broadcast: false,
            attestation: None,
            proof: None,
        })
    }

    /// Submete o `OP_RETURN` via `BitcoinAnchorTransport` e verifica offline a prova SPV
    /// (checkpoint fixado + piso de dificuldade + chainwork + ramo de Merkle + confirmações)
    /// antes de marcar `broadcast: true`.
    pub fn publish_bitcoin<T: BitcoinAnchorTransport>(
        &self,
        state_root: &[u8; 32],
        policy: &BitcoinChainPolicy,
        transport: &T,
    ) -> Result<AnchorPlan, ChainError> {
        policy.validate()?;
        let mut plan = self.plan(state_root)?;
        let proof = transport.broadcast_op_return(&plan.op_return, policy.min_confirmations)?;
        proof.verify(state_root, policy)?;
        plan.broadcast = true;
        plan.proof = Some(proof);
        Ok(plan)
    }

    /// Submete o `AnchorPlan` ao gateway de ancoragem e marca `broadcast: true`
    /// somente após verificar a `AnchorAttestation` retornada contra as chaves
    /// de testemunhas fixadas e o `state_root` esperado.
    pub fn publish<C: AnchorGatewayClient>(
        &self,
        state_root: &[u8; 32],
        gateway: &C,
        trust: &AnchorTrustPolicy,
    ) -> Result<AnchorPlan, ChainError> {
        let mut plan = self.plan(state_root)?;
        let attestation = gateway.submit_anchor(&plan)?;
        attestation
            .verify(trust)
            .map_err(|_| ChainError::AnchorAttestation("unverified"))?;
        let expected_digest = hex::encode(state_root);
        let actual_digest = attestation
            .payload_digest
            .strip_prefix("0x")
            .unwrap_or(&attestation.payload_digest);
        if !actual_digest.eq_ignore_ascii_case(&expected_digest) {
            return Err(ChainError::AnchorAttestation("payload_mismatch"));
        }
        plan.broadcast = true;
        plan.attestation = Some(attestation);
        Ok(plan)
    }
}

fn evm_address(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("0x") else {
        return false;
    };
    rest.len() == 40 && rest.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_rbf_fee_sats(fee_btc: Option<f64>, max_total_fee_sats: u64) -> Result<u64, ChainError> {
    let fee_btc = fee_btc.ok_or(ChainError::BitcoinProof(BITCOIN_ERR_MISSING_OR_INVALID_FEE))?;
    if !fee_btc.is_finite() || fee_btc < 0.0 {
        return Err(ChainError::BitcoinProof(BITCOIN_ERR_MISSING_OR_INVALID_FEE));
    }
    let fee_sats_f64 = (fee_btc * 100_000_000.0).round();
    if !fee_sats_f64.is_finite() || fee_sats_f64 > u64::MAX as f64 {
        return Err(ChainError::BitcoinProof("total_fee_cap_exceeded"));
    }
    let fee_sats = fee_sats_f64 as u64;
    if fee_sats > max_total_fee_sats {
        return Err(ChainError::BitcoinProof("total_fee_cap_exceeded"));
    }
    Ok(fee_sats)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mine_header_with_bits(prev_hash: [u8; 32], merkle_root: [u8; 32], bits: u32) -> [u8; 80] {
        let max_target_be = compact_bits_to_target_be(bits).expect("valid compact bits");
        let mut header = [0u8; 80];
        header[0..4].copy_from_slice(&1u32.to_le_bytes());
        header[4..36].copy_from_slice(&prev_hash);
        header[36..68].copy_from_slice(&merkle_root);
        header[68..72].copy_from_slice(&1_700_000_000u32.to_le_bytes());
        header[72..76].copy_from_slice(&bits.to_le_bytes());
        for nonce in 0u32..100_000 {
            header[76..80].copy_from_slice(&nonce.to_le_bytes());
            if verify_header_pow(&header, &max_target_be).is_ok() {
                return header;
            }
        }
        panic!("failed to mine synthetic header");
    }

    fn mine_header(prev_hash: [u8; 32], merkle_root: [u8; 32]) -> [u8; 80] {
        // Regtest-like compact target (0x207fffff): ~50% of hashes satisfy PoW.
        mine_header_with_bits(prev_hash, merkle_root, POW_LIMIT_BITS_REGTEST)
    }

    fn synthetic_raw_tx(op_return: &[u8; 37]) -> Vec<u8> {
        let mut tx = Vec::new();
        tx.extend_from_slice(&2u32.to_le_bytes()); // version
        tx.push(0x01); // 1 input
        tx.extend_from_slice(&[0x11; 32]); // prevout txid
        tx.extend_from_slice(&0u32.to_le_bytes()); // vout
        tx.push(0x00); // scriptSig len
        tx.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // sequence
        tx.push(0x01); // 1 output
        tx.extend_from_slice(&0u64.to_le_bytes()); // value = 0
        tx.push((2 + BTC_OP_RETURN_LEN) as u8); // scriptPubKey len
        tx.push(0x6a); // OP_RETURN
        tx.push(BTC_OP_RETURN_LEN as u8); // push 37 bytes
        tx.extend_from_slice(op_return);
        tx.extend_from_slice(&0u32.to_le_bytes()); // locktime
        tx
    }

    struct MockTransport {
        proof: AnchorProof,
    }

    impl BitcoinAnchorTransport for MockTransport {
        fn broadcast_op_return(
            &self,
            _op_return: &[u8; BTC_OP_RETURN_LEN],
            _min_confirmations: u32,
        ) -> Result<AnchorProof, ChainError> {
            Ok(self.proof.clone())
        }
    }

    const TEST_CHECKPOINT: [u8; 32] = [0x01; 32];

    fn build_valid_proof(state_root: &[u8; 32], confirmations: u32) -> AnchorProof {
        let op_return = btc_op_return(state_root);
        let raw_tx = synthetic_raw_tx(&op_return);
        let txid = double_sha256(&raw_tx);
        let coinbase_txid = [0xaa; 32];
        let txids = vec![coinbase_txid, txid];
        let merkle_branch = build_btc_merkle_branch(&txids, 1).unwrap();
        let merkle_root = compute_btc_merkle_root(txid, &merkle_branch, 1).unwrap();

        let mut headers = Vec::new();
        let mut prev = TEST_CHECKPOINT;
        for i in 0..confirmations {
            let root = if i == 0 { merkle_root } else { [i as u8; 32] };
            let h = mine_header(prev, root);
            prev = double_sha256(&h);
            headers.push(h);
        }

        AnchorProof {
            raw_tx,
            txid,
            merkle_branch,
            tx_index: 1,
            headers,
            confirmations,
        }
    }

    #[test]
    fn publish_broadcasts_and_verifies_spv_proof_offline() {
        let state_root = [0x42; 32];
        let publisher = AnchorPublisher {
            evm_contract_address: "0x1111111111111111111111111111111111111111".into(),
        };
        let policy = BitcoinChainPolicy::regtest_for_tests(TEST_CHECKPOINT, 3, 6);

        // AbsentBitcoinTransport fails closed.
        assert_eq!(
            publisher
                .publish_bitcoin(&state_root, &policy, &AbsentBitcoinTransport)
                .unwrap_err(),
            ChainError::RpcAbsent
        );

        let proof = build_valid_proof(&state_root, 3);
        let plan = publisher
            .publish_bitcoin(
                &state_root,
                &policy,
                &MockTransport {
                    proof: proof.clone(),
                },
            )
            .unwrap();
        assert!(plan.broadcast);
        assert_eq!(plan.proof, Some(proof));
    }

    #[test]
    fn spv_proof_rejects_regtest_under_mainnet_and_testnet_policies() {
        let state_root = [0x42; 32];
        let proof = build_valid_proof(&state_root, 2);

        // Production mainnet and testnet policies reject 0x207fffff regtest headers.
        let mainnet = BitcoinChainPolicy::mainnet(TEST_CHECKPOINT, 2).unwrap();
        assert_eq!(
            proof.verify(&state_root, &mainnet).unwrap_err(),
            ChainError::BitcoinProof("pow_difficulty_below_floor")
        );

        let testnet = BitcoinChainPolicy::testnet(TEST_CHECKPOINT, 2).unwrap();
        assert_eq!(
            proof.verify(&state_root, &testnet).unwrap_err(),
            ChainError::BitcoinProof("pow_difficulty_below_floor")
        );

        // Production constructors reject regtest nBits and unpinned zero checkpoints.
        assert_eq!(
            BitcoinChainPolicy::new(TEST_CHECKPOINT, POW_LIMIT_BITS_REGTEST, 4, 2).unwrap_err(),
            ChainError::BitcoinProof("pow_difficulty_below_floor")
        );
        assert_eq!(
            BitcoinChainPolicy::mainnet([0u8; 32], 2).unwrap_err(),
            ChainError::BitcoinProof("unpinned_checkpoint")
        );
        assert_eq!(
            BitcoinChainPolicy::testnet([0u8; 32], 2).unwrap_err(),
            ChainError::BitcoinProof("unpinned_checkpoint")
        );

        // Deserializing a regtest policy JSON fails closed because allow_regtest is skipped.
        let raw_json = serde_json::json!({
            "checkpoint_hash": hex::encode(TEST_CHECKPOINT),
            "max_target_bits": POW_LIMIT_BITS_REGTEST,
            "min_chainwork": 4,
            "min_confirmations": 2
        });
        let deserialized: BitcoinChainPolicy = serde_json::from_value(raw_json).unwrap();
        assert_eq!(
            proof.verify(&state_root, &deserialized).unwrap_err(),
            ChainError::BitcoinProof("pow_difficulty_below_floor")
        );
    }

    #[test]
    fn spv_proof_rejects_unconfirmed_malformed_or_tampered_inputs() {
        let state_root = [0x55; 32];
        let publisher = AnchorPublisher {
            evm_contract_address: "0x1111111111111111111111111111111111111111".into(),
        };
        let policy = BitcoinChainPolicy::regtest_for_tests(TEST_CHECKPOINT, 2, 4);

        // Insufficient confirmations.
        let short_proof = build_valid_proof(&state_root, 1);
        assert_eq!(
            publisher
                .publish_bitcoin(&state_root, &policy, &MockTransport { proof: short_proof })
                .unwrap_err(),
            ChainError::BitcoinProof("insufficient_confirmations")
        );

        // Wrong state root payload.
        let wrong_root_proof = build_valid_proof(&[0x99; 32], 2);
        assert_eq!(
            publisher
                .publish_bitcoin(
                    &state_root,
                    &policy,
                    &MockTransport {
                        proof: wrong_root_proof
                    }
                )
                .unwrap_err(),
            ChainError::InvalidAnchorPrefix
        );

        // Tampered Merkle branch.
        let mut bad_merkle = build_valid_proof(&state_root, 2);
        bad_merkle.merkle_branch[0][0] ^= 0xff;
        assert_eq!(
            bad_merkle.verify(&state_root, &policy).unwrap_err(),
            ChainError::BitcoinProof("merkle_root_mismatch")
        );

        // Broken header chain.
        let mut broken_chain = build_valid_proof(&state_root, 2);
        broken_chain.headers[1][4] ^= 0x01;
        assert_eq!(
            broken_chain.verify(&state_root, &policy).unwrap_err(),
            ChainError::BitcoinProof("header_chain_broken")
        );

        // Wrong pinned checkpoint hash.
        let wrong_checkpoint_policy = BitcoinChainPolicy::regtest_for_tests([0xfe; 32], 2, 4);
        let valid = build_valid_proof(&state_root, 2);
        assert_eq!(
            valid
                .verify(&state_root, &wrong_checkpoint_policy)
                .unwrap_err(),
            ChainError::BitcoinProof("checkpoint_mismatch")
        );

        // Insufficient cumulative chainwork.
        let high_work_policy = BitcoinChainPolicy::regtest_for_tests(TEST_CHECKPOINT, 2, 100);
        assert_eq!(
            valid.verify(&state_root, &high_work_policy).unwrap_err(),
            ChainError::BitcoinProof("insufficient_chainwork")
        );
    }

    #[test]
    fn http_bitcoin_rpc_broadcasts_with_auth_and_builds_verified_spv_proof() {
        let state_root = [0x77; 32];
        let proof = build_valid_proof(&state_root, 2);
        let raw_tx_hex = hex::encode(&proof.raw_tx);
        let mut txid_display = proof.txid;
        txid_display.reverse();
        let txid_hex = hex::encode(txid_display);
        let mut coinbase_display = [0xaa; 32];
        coinbase_display.reverse();
        let coinbase_hex = hex::encode(coinbase_display);

        let mut h0_display = double_sha256(&proof.headers[0]);
        h0_display.reverse();
        let h0_hex = hex::encode(h0_display);
        let mut h1_display = double_sha256(&proof.headers[1]);
        h1_display.reverse();
        let h1_hex = hex::encode(h1_display);

        let hdr0_raw_hex = hex::encode(proof.headers[0]);
        let hdr1_raw_hex = hex::encode(proof.headers[1]);

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for _ in 0..16 {
                let Ok((mut sock, _)) = listener.accept() else {
                    return;
                };
                let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut buf = [0u8; 8192];
                let n = std::io::Read::read(&mut sock, &mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if !req.contains("Authorization: Bearer btc-secret") {
                    let resp = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = std::io::Write::write_all(&mut sock, resp.as_bytes());
                    continue;
                }
                let body = if req.contains("createrawtransaction") {
                    format!(r#"{{"result":"{raw_tx_hex}","error":null}}"#)
                } else if req.contains("fundrawtransaction") {
                    format!(r#"{{"result":{{"hex":"{raw_tx_hex}"}},"error":null}}"#)
                } else if req.contains("signrawtransactionwithwallet") {
                    format!(r#"{{"result":{{"hex":"{raw_tx_hex}","complete":true}},"error":null}}"#)
                } else if req.contains("sendrawtransaction") {
                    format!(r#"{{"result":"{txid_hex}","error":null}}"#)
                } else if req.contains("getrawtransaction") {
                    format!(
                        r#"{{"result":{{"blockhash":"{h0_hex}","confirmations":2,"hex":"{raw_tx_hex}"}},"error":null}}"#
                    )
                } else if req.contains("\"getblock\"") {
                    format!(r#"{{"result":{{"tx":["{coinbase_hex}","{txid_hex}"]}},"error":null}}"#)
                } else if req.contains("getblockheader") && req.contains("false") {
                    if req.contains(&h0_hex) {
                        format!(r#"{{"result":"{hdr0_raw_hex}","error":null}}"#)
                    } else {
                        format!(r#"{{"result":"{hdr1_raw_hex}","error":null}}"#)
                    }
                } else if req.contains("getblockheader") && req.contains("true") {
                    format!(r#"{{"result":{{"nextblockhash":"{h1_hex}"}},"error":null}}"#)
                } else {
                    r#"{"result":null,"error":{"code":-32601,"message":"unknown"}}"#.to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = std::io::Write::write_all(&mut sock, resp.as_bytes());
            }
        });

        let publisher = AnchorPublisher {
            evm_contract_address: "0x2222222222222222222222222222222222222222".into(),
        };
        let chain_policy = BitcoinChainPolicy::regtest_for_tests(TEST_CHECKPOINT, 2, 4);
        // Unauthenticated client rejected with RpcAuth.
        let unauth = HttpBitcoinRpc::new(format!("http://127.0.0.1:{port}"));
        assert_eq!(
            publisher
                .publish_bitcoin(&state_root, &chain_policy, &unauth)
                .unwrap_err(),
            ChainError::RpcAuth
        );

        // Authenticated client succeeds and validates SPV proof.
        let authed =
            HttpBitcoinRpc::new(format!("http://127.0.0.1:{port}")).with_bearer_token("btc-secret");
        let plan = publisher
            .publish_bitcoin(&state_root, &chain_policy, &authed)
            .unwrap();
        assert!(plan.broadcast);
        assert_eq!(plan.proof.as_ref().unwrap().confirmations, 2);
    }

    #[test]
    fn psbt_hsm_policy_enforces_fee_caps_utxo_locking_and_rbf_bump() {
        let state_root = [0x88; 32];
        let op_return = btc_op_return(&state_root);
        let proof = build_valid_proof(&state_root, 2);
        let raw_tx_hex = hex::encode(&proof.raw_tx);
        let txid_hex = proof.txid_display_hex();
        let mut coinbase_display = [0xaa; 32];
        coinbase_display.reverse();
        let coinbase_hex = hex::encode(coinbase_display);
        let mut h0_display = double_sha256(&proof.headers[0]);
        h0_display.reverse();
        let h0_hex = hex::encode(h0_display);
        let mut h1_display = double_sha256(&proof.headers[1]);
        h1_display.reverse();
        let h1_hex = hex::encode(h1_display);
        let hdr0_raw_hex = hex::encode(proof.headers[0]);
        let hdr1_raw_hex = hex::encode(proof.headers[1]);

        // Mock isolated PSBT HSM signer.
        let hsm_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let hsm_port = hsm_listener.local_addr().unwrap().port();
        let hsm_sign_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hsm_sign_calls_srv = std::sync::Arc::clone(&hsm_sign_calls);
        std::thread::spawn(move || {
            for _ in 0..4 {
                let Ok((mut sock, _)) = hsm_listener.accept() else {
                    return;
                };
                let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut buf = [0u8; 8192];
                let n = std::io::Read::read(&mut sock, &mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if !req.contains("Authorization: Bearer hsm-token") {
                    let resp =
                        "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = std::io::Write::write_all(&mut sock, resp.as_bytes());
                    continue;
                }
                hsm_sign_calls_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let body = r#"{"psbt":"cHNidP8BAHECAAAAsigned"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = std::io::Write::write_all(&mut sock, resp.as_bytes());
            }
        });

        // Mock Bitcoin Core RPC supporting PSBT + estimatesmartfee + lockUnspents + RBF psbtbumpfee.
        let rpc_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let rpc_port = rpc_listener.local_addr().unwrap().port();
        let high_fee = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let high_fee_srv = std::sync::Arc::clone(&high_fee);
        let psbtbumpfee_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let psbtbumpfee_calls_srv = std::sync::Arc::clone(&psbtbumpfee_calls);
        let broadcast_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let broadcast_calls_srv = std::sync::Arc::clone(&broadcast_calls);
        let txid_hex_srv = txid_hex.clone();
        std::thread::spawn(move || {
            for _ in 0..24 {
                let Ok((mut sock, _)) = rpc_listener.accept() else {
                    return;
                };
                let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut buf = [0u8; 8192];
                let n = std::io::Read::read(&mut sock, &mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.contains("estimatesmartfee") {
                    if high_fee_srv.load(std::sync::atomic::Ordering::SeqCst) {
                        // 0.01 BTC/kvB = 1000 sat/vB -> exceeds max_fee_rate_sat_vb (150).
                        r#"{"result":{"feerate":0.01},"error":null}"#.to_string()
                    } else {
                        // 0.0002 BTC/kvB = 20 sat/vB -> within policy.
                        r#"{"result":{"feerate":0.0002},"error":null}"#.to_string()
                    }
                } else if req.contains("walletcreatefundedpsbt") {
                    assert!(req.contains("\"replaceable\":true"));
                    assert!(req.contains("\"lockUnspents\":true"));
                    r#"{"result":{"psbt":"cHNidP8BAHECAAAAunsigned","fee":0.000015},"error":null}"#
                        .to_string()
                } else if req.contains("finalizepsbt") {
                    assert!(req.contains("cHNidP8BAHECAAAAsigned"));
                    format!(r#"{{"result":{{"hex":"{raw_tx_hex}","complete":true}},"error":null}}"#)
                } else if req.contains("sendrawtransaction") {
                    broadcast_calls_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    format!(r#"{{"result":"{txid_hex_srv}","error":null}}"#)
                } else if req.contains("psbtbumpfee") {
                    psbtbumpfee_calls_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    assert!(req.contains("\"fee_rate\":45"));
                    r#"{"result":{"psbt":"cHNidP8BAHECAAAAunsigned_rbf","fee":0.00002},"error":null}"#
                        .to_string()
                } else if req.contains("getrawtransaction") {
                    format!(
                        r#"{{"result":{{"blockhash":"{h0_hex}","confirmations":2,"hex":"{raw_tx_hex}"}},"error":null}}"#
                    )
                } else if req.contains("\"getblock\"") {
                    format!(
                        r#"{{"result":{{"tx":["{coinbase_hex}","{txid_hex_srv}"]}},"error":null}}"#
                    )
                } else if req.contains("getblockheader") && req.contains("false") {
                    if req.contains(&h0_hex) {
                        format!(r#"{{"result":"{hdr0_raw_hex}","error":null}}"#)
                    } else {
                        format!(r#"{{"result":"{hdr1_raw_hex}","error":null}}"#)
                    }
                } else if req.contains("getblockheader") && req.contains("true") {
                    format!(r#"{{"result":{{"nextblockhash":"{h1_hex}"}},"error":null}}"#)
                } else {
                    r#"{"result":null,"error":{"code":-32601,"message":"unknown"}}"#.to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = std::io::Write::write_all(&mut sock, resp.as_bytes());
            }
        });

        let rpc = HttpBitcoinRpc::new(format!("http://127.0.0.1:{rpc_port}"))
            .with_bearer_token("btc-secret");
        let signer = HttpPsbtHsmSigner::new(format!("http://127.0.0.1:{hsm_port}"), "hsm-token");
        let policy = BitcoinBroadcastPolicy {
            min_confirmations: 2,
            max_fee_rate_sat_vb: 150,
            max_total_fee_sats: 50_000,
            confirm_target_blocks: 3,
            enable_rbf: true,
            lock_utxos: true,
        };

        // 1. Policy fee cap rejects excessive fee rate before creating PSBT.
        high_fee.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            rpc.broadcast_op_return_with_policy(&op_return, &policy, &signer)
                .unwrap_err(),
            ChainError::BitcoinProof("fee_rate_cap_exceeded")
        );

        // 2. Within policy fee cap: PSBT funded (with lockUnspents+replaceable), signed by HSM, broadcast, SPV verified.
        high_fee.store(false, std::sync::atomic::Ordering::SeqCst);
        let verified = rpc
            .broadcast_op_return_with_policy(&op_return, &policy, &signer)
            .unwrap();
        let chain_policy = BitcoinChainPolicy::regtest_for_tests(TEST_CHECKPOINT, 2, 4);
        verified.verify(&state_root, &chain_policy).unwrap();
        assert_eq!(verified.txid_display_hex(), txid_hex);

        // 3. RBF fee bump enforces cap via psbtbumpfee + HSM signer + finalizepsbt + sendrawtransaction.
        assert_eq!(
            rpc.bump_rbf_transaction(&txid_hex, 200, &policy, &signer)
                .unwrap_err(),
            ChainError::BitcoinProof("fee_rate_cap_exceeded")
        );
        let bumped = rpc
            .bump_rbf_transaction(&txid_hex, 45, &policy, &signer)
            .unwrap();
        assert_eq!(bumped, txid_hex);
        assert_eq!(
            psbtbumpfee_calls.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(hsm_sign_calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(broadcast_calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[test]
    fn rbf_rejects_missing_or_excessive_fee_before_broadcast() {
        // Cobertura direta de valores IEEE-754 não finitos, ausentes, negativos e acima do teto.
        assert_eq!(
            validate_rbf_fee_sats(None, 50_000).unwrap_err(),
            ChainError::BitcoinProof("missing_or_invalid_fee")
        );
        assert_eq!(
            validate_rbf_fee_sats(Some(f64::NAN), 50_000).unwrap_err(),
            ChainError::BitcoinProof("missing_or_invalid_fee")
        );
        assert_eq!(
            validate_rbf_fee_sats(Some(f64::INFINITY), 50_000).unwrap_err(),
            ChainError::BitcoinProof("missing_or_invalid_fee")
        );
        assert_eq!(
            validate_rbf_fee_sats(Some(f64::NEG_INFINITY), 50_000).unwrap_err(),
            ChainError::BitcoinProof("missing_or_invalid_fee")
        );
        assert_eq!(
            validate_rbf_fee_sats(Some(-0.00001), 50_000).unwrap_err(),
            ChainError::BitcoinProof("missing_or_invalid_fee")
        );
        assert_eq!(
            validate_rbf_fee_sats(Some(0.0006), 50_000).unwrap_err(),
            ChainError::BitcoinProof("total_fee_cap_exceeded")
        );
        assert_eq!(
            validate_rbf_fee_sats(Some(1e308), 50_000).unwrap_err(),
            ChainError::BitcoinProof("total_fee_cap_exceeded")
        );
        assert_eq!(validate_rbf_fee_sats(Some(0.0), 50_000).unwrap(), 0);
        assert_eq!(validate_rbf_fee_sats(Some(0.0005), 50_000).unwrap(), 50_000);

        struct CountingSigner {
            calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        }
        impl PsbtSigner for CountingSigner {
            fn sign_psbt(&self, _psbt_base64: &str) -> Result<String, ChainError> {
                self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok("cHNidP8BAHECAAAAsigned".to_string())
            }
        }

        let responses = std::sync::Arc::new(std::sync::Mutex::new(
            std::collections::VecDeque::from(vec![
                // 1. Campo `fee` ausente.
                r#"{"result":{"psbt":"cHNidP8BAHECAAAAunsigned_rbf"},"error":null}"#.to_string(),
                // 2. Campo `fee` com string "NaN".
                r#"{"result":{"psbt":"cHNidP8BAHECAAAAunsigned_rbf","fee":"NaN"},"error":null}"#
                    .to_string(),
                // 3. Campo `fee` nulo.
                r#"{"result":{"psbt":"cHNidP8BAHECAAAAunsigned_rbf","fee":null},"error":null}"#
                    .to_string(),
                // 4. Campo `fee` negativo.
                r#"{"result":{"psbt":"cHNidP8BAHECAAAAunsigned_rbf","fee":-0.00001},"error":null}"#
                    .to_string(),
                // 5. Campo `fee` acima de policy.max_total_fee_sats (60_000 > 50_000).
                r#"{"result":{"psbt":"cHNidP8BAHECAAAAunsigned_rbf","fee":0.0006},"error":null}"#
                    .to_string(),
            ]),
        ));

        let psbtbumpfee_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let legacy_bumpfee_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let finalize_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let broadcast_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sign_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let rpc_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let rpc_port = rpc_listener.local_addr().unwrap().port();
        let responses_srv = std::sync::Arc::clone(&responses);
        let psbtbumpfee_calls_srv = std::sync::Arc::clone(&psbtbumpfee_calls);
        let legacy_bumpfee_calls_srv = std::sync::Arc::clone(&legacy_bumpfee_calls);
        let finalize_calls_srv = std::sync::Arc::clone(&finalize_calls);
        let broadcast_calls_srv = std::sync::Arc::clone(&broadcast_calls);

        std::thread::spawn(move || {
            for _ in 0..10 {
                let Ok((mut sock, _)) = rpc_listener.accept() else {
                    return;
                };
                let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut buf = [0u8; 8192];
                let n = std::io::Read::read(&mut sock, &mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.contains("psbtbumpfee") {
                    psbtbumpfee_calls_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    responses_srv
                        .lock()
                        .unwrap()
                        .pop_front()
                        .unwrap_or_else(|| {
                            r#"{"result":null,"error":{"code":-1,"message":"exhausted"}}"#
                                .to_string()
                        })
                } else if req.contains("\"bumpfee\"") {
                    legacy_bumpfee_calls_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    r#"{"result":{"txid":"0000000000000000000000000000000000000000000000000000000000000000"},"error":null}"#
                        .to_string()
                } else if req.contains("finalizepsbt") {
                    finalize_calls_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    r#"{"result":{"hex":"01000000","complete":true},"error":null}"#.to_string()
                } else if req.contains("sendrawtransaction") {
                    broadcast_calls_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    r#"{"result":"0000000000000000000000000000000000000000000000000000000000000000","error":null}"#
                        .to_string()
                } else {
                    r#"{"result":null,"error":{"code":-32601,"message":"unknown"}}"#.to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = std::io::Write::write_all(&mut sock, resp.as_bytes());
            }
        });

        let rpc = HttpBitcoinRpc::new(format!("http://127.0.0.1:{rpc_port}"))
            .with_bearer_token("btc-secret");
        let signer = CountingSigner {
            calls: std::sync::Arc::clone(&sign_calls),
        };
        let policy = BitcoinBroadcastPolicy {
            min_confirmations: 2,
            max_fee_rate_sat_vb: 150,
            max_total_fee_sats: 50_000,
            confirm_target_blocks: 3,
            enable_rbf: true,
            lock_utxos: true,
        };
        let txid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        // 1. fee ausente -> rejeita antes de assinar ou transmitir.
        assert_eq!(
            rpc.bump_rbf_transaction(txid, 45, &policy, &signer)
                .unwrap_err(),
            ChainError::BitcoinProof("missing_or_invalid_fee")
        );
        // 2. fee "NaN" -> rejeita antes de assinar ou transmitir.
        assert_eq!(
            rpc.bump_rbf_transaction(txid, 45, &policy, &signer)
                .unwrap_err(),
            ChainError::BitcoinProof("missing_or_invalid_fee")
        );
        // 3. fee null -> rejeita antes de assinar ou transmitir.
        assert_eq!(
            rpc.bump_rbf_transaction(txid, 45, &policy, &signer)
                .unwrap_err(),
            ChainError::BitcoinProof("missing_or_invalid_fee")
        );
        // 4. fee negativo -> rejeita antes de assinar ou transmitir.
        assert_eq!(
            rpc.bump_rbf_transaction(txid, 45, &policy, &signer)
                .unwrap_err(),
            ChainError::BitcoinProof("missing_or_invalid_fee")
        );
        // 5. fee acima de max_total_fee_sats -> rejeita antes de assinar ou transmitir.
        assert_eq!(
            rpc.bump_rbf_transaction(txid, 45, &policy, &signer)
                .unwrap_err(),
            ChainError::BitcoinProof("total_fee_cap_exceeded")
        );

        assert_eq!(
            psbtbumpfee_calls.load(std::sync::atomic::Ordering::SeqCst),
            5
        );
        assert_eq!(
            legacy_bumpfee_calls.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        assert_eq!(sign_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(finalize_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(broadcast_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[test]
    fn bitcoin_custody_env_rejects_raw_private_key_vars() {
        assert!(validate_bitcoin_custody_env(|_| None).is_ok());
        assert_eq!(
            validate_bitcoin_custody_env(|name| {
                if name == "BITCOIN_PRIVATE_KEY" {
                    Some("L1aW4aubDFB7yfras2S1mN3bqg9nwySY8nkoLmJebSLD5BWv3ENZ".to_string())
                } else {
                    None
                }
            })
            .unwrap_err(),
            ChainError::BitcoinProof("forbidden_raw_privkey_env")
        );
    }
}

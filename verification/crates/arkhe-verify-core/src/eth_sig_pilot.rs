//! Pure, injective binary codec and EIP-191 helpers for the
//! `verify_ethereum_message` MCP gateway pilot (`ARKHE:ETH-SIG-PILOT:CODEC:v1`).
//!
//! No I/O, no clock, no C FFI: safe for `wasm32-unknown-unknown` and `arkhe-verify-core`.

use crate::hash::sha256;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};

pub const CODEC_VERSION: u8 = 0x01;
pub const INPUT_DOMAIN_TAG: &[u8] = b"ARKHE:MCP:INPUT:v1";
pub const RESPONSE_DOMAIN_TAG: &[u8] = b"ARKHE:MCP:RESPONSE:v1";

/// Maximum bounded message size accepted by the codec (64 KiB).
pub const MAX_MESSAGE_BYTES: usize = 65_536;

/// Half the secp256k1 group order `(n - 1) / 2` (EIP-2 canonical low-S ceiling).
pub const SECP256K1_HALF_N: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

mod serde_sig65 {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8; 65], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&format!("0x{}", hex::encode(bytes)))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 65], D::Error>
    where
        D: Deserializer<'de>,
    {
        let s: String = serde::Deserialize::deserialize(deserializer)?;
        super::parse_eth_signature_hex(&s).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EthSigInputRecord {
    pub server_id: String,
    pub tool_id: String,
    pub address: [u8; 20],
    pub message: Vec<u8>,
    #[serde(with = "serde_sig65")]
    pub signature: [u8; 65],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EthSigResponseRecord {
    pub server_id: String,
    pub tool_id: String,
    pub valid: bool,
    pub recovered_address: Option<[u8; 20]>,
    pub error_code: String,
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), String> {
    let len = u32::try_from(bytes.len()).map_err(|_| "field length exceeds u32".to_string())?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn read_u8(bytes: &[u8], cursor: &mut usize, label: &str) -> Result<u8, String> {
    let b = *bytes
        .get(*cursor)
        .ok_or_else(|| format!("unexpected EOF reading {label}"))?;
    *cursor += 1;
    Ok(b)
}

fn read_u32be(bytes: &[u8], cursor: &mut usize, label: &str) -> Result<usize, String> {
    let end = cursor
        .checked_add(4)
        .ok_or_else(|| format!("cursor overflow reading {label}"))?;
    let slice = bytes
        .get(*cursor..end)
        .ok_or_else(|| format!("unexpected EOF reading length for {label}"))?;
    *cursor = end;
    let arr: [u8; 4] = slice.try_into().map_err(|_| "length slice".to_string())?;
    usize::try_from(u32::from_be_bytes(arr)).map_err(|_| format!("{label} length overflow"))
}

fn read_len_prefixed<'a>(
    bytes: &'a [u8],
    cursor: &mut usize,
    label: &str,
    max_len: usize,
) -> Result<&'a [u8], String> {
    let len = read_u32be(bytes, cursor, label)?;
    if len > max_len {
        return Err(format!("{label} length {len} exceeds maximum {max_len}"));
    }
    let end = cursor
        .checked_add(len)
        .ok_or_else(|| format!("cursor overflow reading {label}"))?;
    let slice = bytes
        .get(*cursor..end)
        .ok_or_else(|| format!("unexpected EOF reading {label} payload"))?;
    *cursor = end;
    Ok(slice)
}

fn read_utf8_field(
    bytes: &[u8],
    cursor: &mut usize,
    label: &str,
    max_len: usize,
) -> Result<String, String> {
    let slice = read_len_prefixed(bytes, cursor, label, max_len)?;
    std::str::from_utf8(slice)
        .map(str::to_owned)
        .map_err(|_| format!("{label} is not valid UTF-8"))
}

/// Encode `EthSigInputRecord` into the versioned, domain-separated, injective
/// binary preimage:
/// `[0x01] || u32be(len(tag)) || tag || u32be(len(server_id)) || server_id ||`
/// `u32be(len(tool_id)) || tool_id || u32be(20) || address[20] ||`
/// `u32be(len(message)) || message || u32be(65) || signature[65]`.
pub fn encode_input_preimage(record: &EthSigInputRecord) -> Result<Vec<u8>, String> {
    if record.server_id.is_empty() || record.tool_id.is_empty() {
        return Err("server_id and tool_id must be non-empty".into());
    }
    if record.message.len() > MAX_MESSAGE_BYTES {
        return Err("message exceeds MAX_MESSAGE_BYTES".into());
    }
    let mut out = Vec::with_capacity(
        1 + 4
            + INPUT_DOMAIN_TAG.len()
            + 4
            + record.server_id.len()
            + 4
            + record.tool_id.len()
            + 4
            + 20
            + 4
            + record.message.len()
            + 4
            + 65,
    );
    out.push(CODEC_VERSION);
    push_len_prefixed(&mut out, INPUT_DOMAIN_TAG)?;
    push_len_prefixed(&mut out, record.server_id.as_bytes())?;
    push_len_prefixed(&mut out, record.tool_id.as_bytes())?;
    push_len_prefixed(&mut out, &record.address)?;
    push_len_prefixed(&mut out, &record.message)?;
    push_len_prefixed(&mut out, &record.signature)?;
    Ok(out)
}

/// Strictly decode an `EthSigInputRecord` preimage, rejecting wrong version,
/// wrong domain tag, malformed lengths, invalid UTF-8, or any trailing bytes.
pub fn decode_input_preimage(bytes: &[u8]) -> Result<EthSigInputRecord, String> {
    let mut cursor = 0;
    let version = read_u8(bytes, &mut cursor, "version")?;
    if version != CODEC_VERSION {
        return Err(format!("unsupported codec version {version}"));
    }
    let domain_tag = read_len_prefixed(bytes, &mut cursor, "domain_tag", 256)?;
    if domain_tag != INPUT_DOMAIN_TAG {
        return Err("invalid domain_tag for input preimage".into());
    }
    let server_id = read_utf8_field(bytes, &mut cursor, "server_id", 256)?;
    if server_id.is_empty() {
        return Err("server_id must be non-empty".into());
    }
    let tool_id = read_utf8_field(bytes, &mut cursor, "tool_id", 256)?;
    if tool_id.is_empty() {
        return Err("tool_id must be non-empty".into());
    }
    let addr_slice = read_len_prefixed(bytes, &mut cursor, "address", 20)?;
    let address: [u8; 20] = addr_slice
        .try_into()
        .map_err(|_| "address must be exactly 20 bytes".to_string())?;
    let message = read_len_prefixed(bytes, &mut cursor, "message", MAX_MESSAGE_BYTES)?.to_vec();
    let sig_slice = read_len_prefixed(bytes, &mut cursor, "signature", 65)?;
    let signature: [u8; 65] = sig_slice
        .try_into()
        .map_err(|_| "signature must be exactly 65 bytes".to_string())?;
    if cursor != bytes.len() {
        return Err(format!(
            "trailing bytes detected after input preimage: {} extra byte(s)",
            bytes.len() - cursor
        ));
    }
    Ok(EthSigInputRecord {
        server_id,
        tool_id,
        address,
        message,
        signature,
    })
}

/// Encode `EthSigResponseRecord` into the versioned, domain-separated, injective
/// binary preimage:
/// `[0x01] || u32be(len(tag)) || tag || u32be(len(server_id)) || server_id ||`
/// `u32be(len(tool_id)) || tool_id || [valid_u8] || [has_recovered_u8] ||`
/// `u32be(len(rec)) || rec || u32be(len(error_code)) || error_code`.
pub fn encode_response_preimage(record: &EthSigResponseRecord) -> Result<Vec<u8>, String> {
    if record.server_id.is_empty() || record.tool_id.is_empty() {
        return Err("server_id and tool_id must be non-empty".into());
    }
    let mut out = Vec::with_capacity(
        1 + 4
            + RESPONSE_DOMAIN_TAG.len()
            + 4
            + record.server_id.len()
            + 4
            + record.tool_id.len()
            + 2
            + 4
            + 20
            + 4
            + record.error_code.len(),
    );
    out.push(CODEC_VERSION);
    push_len_prefixed(&mut out, RESPONSE_DOMAIN_TAG)?;
    push_len_prefixed(&mut out, record.server_id.as_bytes())?;
    push_len_prefixed(&mut out, record.tool_id.as_bytes())?;
    out.push(u8::from(record.valid));
    match &record.recovered_address {
        Some(addr) => {
            out.push(1);
            push_len_prefixed(&mut out, addr)?;
        }
        None => {
            out.push(0);
            push_len_prefixed(&mut out, &[])?;
        }
    }
    push_len_prefixed(&mut out, record.error_code.as_bytes())?;
    Ok(out)
}

/// Strictly decode an `EthSigResponseRecord` preimage, rejecting wrong version,
/// wrong domain tag, invalid boolean/option tags, wrong lengths, or trailing bytes.
pub fn decode_response_preimage(bytes: &[u8]) -> Result<EthSigResponseRecord, String> {
    let mut cursor = 0;
    let version = read_u8(bytes, &mut cursor, "version")?;
    if version != CODEC_VERSION {
        return Err(format!("unsupported codec version {version}"));
    }
    let domain_tag = read_len_prefixed(bytes, &mut cursor, "domain_tag", 256)?;
    if domain_tag != RESPONSE_DOMAIN_TAG {
        return Err("invalid domain_tag for response preimage".into());
    }
    let server_id = read_utf8_field(bytes, &mut cursor, "server_id", 256)?;
    if server_id.is_empty() {
        return Err("server_id must be non-empty".into());
    }
    let tool_id = read_utf8_field(bytes, &mut cursor, "tool_id", 256)?;
    if tool_id.is_empty() {
        return Err("tool_id must be non-empty".into());
    }
    let valid = match read_u8(bytes, &mut cursor, "valid")? {
        0 => false,
        1 => true,
        other => return Err(format!("invalid boolean byte for valid: {other}")),
    };
    let has_rec = read_u8(bytes, &mut cursor, "has_recovered_address")?;
    let rec_slice = read_len_prefixed(bytes, &mut cursor, "recovered_address", 20)?;
    let recovered_address = match has_rec {
        0 => {
            if !rec_slice.is_empty() {
                return Err("recovered_address length must be 0 when absent".into());
            }
            None
        }
        1 => {
            let addr: [u8; 20] = rec_slice
                .try_into()
                .map_err(|_| "recovered_address must be 20 bytes when present".to_string())?;
            Some(addr)
        }
        other => {
            return Err(format!(
                "invalid presence byte for recovered_address: {other}"
            ))
        }
    };
    let error_code = read_utf8_field(bytes, &mut cursor, "error_code", 256)?;
    if cursor != bytes.len() {
        return Err(format!(
            "trailing bytes detected after response preimage: {} extra byte(s)",
            bytes.len() - cursor
        ));
    }
    Ok(EthSigResponseRecord {
        server_id,
        tool_id,
        valid,
        recovered_address,
        error_code,
    })
}

pub fn compute_input_hash(record: &EthSigInputRecord) -> Result<String, String> {
    let preimage = encode_input_preimage(record)?;
    Ok(format!("sha256:{}", hex::encode(sha256(&preimage))))
}

pub fn compute_response_hash(record: &EthSigResponseRecord) -> Result<String, String> {
    let preimage = encode_response_preimage(record)?;
    Ok(format!("sha256:{}", hex::encode(sha256(&preimage))))
}

/// Compute EIP-191 version `0x45` (`personal_sign`) digest using `sha3::Keccak256`:
/// `Keccak256("\x19Ethereum Signed Message:\n" || ascii_dec(message.len()) || message)`.
pub fn eip191_personal_sign_hash_sha3(message: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(b"\x19Ethereum Signed Message:\n");
    hasher.update(message.len().to_string().as_bytes());
    hasher.update(message);
    hasher.finalize().into()
}

pub fn strip_0x(s: &str) -> &str {
    s.strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s)
}

pub fn parse_eth_address_hex(s: &str) -> Result<[u8; 20], String> {
    let raw = strip_0x(s.trim());
    if raw.len() != 40 {
        return Err(format!(
            "ethereum address must be 40 hex chars (got {})",
            raw.len()
        ));
    }
    let bytes = hex::decode(raw).map_err(|e| format!("invalid address hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| "address length mismatch".to_string())
}

pub fn parse_eth_signature_hex(s: &str) -> Result<[u8; 65], String> {
    let raw = strip_0x(s.trim());
    if raw.len() != 130 {
        return Err(format!(
            "ethereum signature must be 130 hex chars (65 bytes, got {})",
            raw.len()
        ));
    }
    let bytes = hex::decode(raw).map_err(|e| format!("invalid signature hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| "signature length mismatch".to_string())
}

pub fn parse_message_hex(s: &str) -> Result<Vec<u8>, String> {
    let raw = strip_0x(s.trim());
    if !raw.len().is_multiple_of(2) {
        return Err("message_hex must have even length".into());
    }
    let bytes = hex::decode(raw).map_err(|e| format!("invalid message_hex: {e}"))?;
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err("message exceeds MAX_MESSAGE_BYTES".into());
    }
    Ok(bytes)
}

pub fn format_eth_address(addr: &[u8; 20]) -> String {
    format!("0x{}", hex::encode(addr))
}

/// Check EIP-2 low-S invariant (`1 <= s <= SECP256K1_HALF_N`) and `r != 0`.
pub fn is_canonical_r_and_low_s(r: &[u8; 32], s: &[u8; 32]) -> bool {
    let r_nonzero = r.iter().any(|&b| b != 0);
    let s_nonzero = s.iter().any(|&b| b != 0);
    r_nonzero && s_nonzero && (*s <= SECP256K1_HALF_N)
}

/// Normalize Ethereum recovery byte `v` in `{0, 1, 27, 28}` to `0` or `1`.
pub fn normalize_recovery_id(v: u8) -> Result<u8, String> {
    match v {
        0 | 1 => Ok(v),
        27 | 28 => Ok(v - 27),
        other => Err(format!("invalid Ethereum recovery id v={other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_input() -> EthSigInputRecord {
        EthSigInputRecord {
            server_id: "eth-sig-local".into(),
            tool_id: "verify_ethereum_message".into(),
            address: parse_eth_address_hex("0x5ce9454909639D2D17A3F753ce7d93fa0b9aB12E").unwrap(),
            message: parse_message_hex("49e299a55346").unwrap(),
            signature: parse_eth_signature_hex(
                "0xe6ca9bba58c88611fad66a6ce8f996908195593807c4b38bd528d2cff09d4eb33e5bfbbf4d3e39b1a2fd816a7680c19ebebaf3a141b239934ad43cb33fcec8ce1c",
            )
            .unwrap(),
        }
    }

    #[test]
    fn roundtrip_input_and_response_injective() {
        let inp = sample_input();
        let pre = encode_input_preimage(&inp).unwrap();
        assert_eq!(decode_input_preimage(&pre).unwrap(), inp);

        let resp = EthSigResponseRecord {
            server_id: "eth-sig-local".into(),
            tool_id: "verify_ethereum_message".into(),
            valid: true,
            recovered_address: Some(inp.address),
            error_code: String::new(),
        };
        let rpre = encode_response_preimage(&resp).unwrap();
        assert_eq!(decode_response_preimage(&rpre).unwrap(), resp);

        let resp_none = EthSigResponseRecord {
            server_id: "eth-sig-local".into(),
            tool_id: "verify_ethereum_message".into(),
            valid: false,
            recovered_address: None,
            error_code: "SIGNATURE_MISMATCH".into(),
        };
        let rpre_none = encode_response_preimage(&resp_none).unwrap();
        assert_eq!(decode_response_preimage(&rpre_none).unwrap(), resp_none);
    }

    #[test]
    fn rejects_trailing_bytes_truncation_and_cross_domain() {
        let inp = sample_input();
        let mut pre = encode_input_preimage(&inp).unwrap();

        // Cross-domain must fail
        assert!(decode_response_preimage(&pre).is_err());

        // Truncated must fail
        for cut in 0..pre.len() {
            assert!(decode_input_preimage(&pre[..cut]).is_err());
        }

        // Trailing bytes must fail
        pre.push(0x00);
        let err = decode_input_preimage(&pre).unwrap_err();
        assert!(err.contains("trailing bytes"), "unexpected error: {err}");

        let resp = EthSigResponseRecord {
            server_id: "eth-sig-local".into(),
            tool_id: "verify_ethereum_message".into(),
            valid: false,
            recovered_address: None,
            error_code: "ERR".into(),
        };
        let mut rpre = encode_response_preimage(&resp).unwrap();
        assert!(decode_input_preimage(&rpre).is_err());
        rpre.push(0x42);
        assert!(decode_response_preimage(&rpre)
            .unwrap_err()
            .contains("trailing bytes"));
    }

    #[test]
    fn negative_boundary_shift_produces_distinct_preimages_and_hashes() {
        let a = EthSigInputRecord {
            server_id: "eth-sig".into(),
            tool_id: "local_verify".into(),
            ..sample_input()
        };
        let b = EthSigInputRecord {
            server_id: "eth-sigl".into(),
            tool_id: "ocal_verify".into(),
            ..sample_input()
        };
        let pre_a = encode_input_preimage(&a).unwrap();
        let pre_b = encode_input_preimage(&b).unwrap();
        assert_ne!(pre_a, pre_b);
        assert_ne!(
            compute_input_hash(&a).unwrap(),
            compute_input_hash(&b).unwrap()
        );
    }

    #[test]
    fn eip191_digest_matches_eth_account_i_heart_sf_vector() {
        // UTF-8 "I♥SF" = 6 bytes (49 e2 99 a5 53 46), NOT 4 chars.
        let msg = parse_message_hex("49e299a55346").unwrap();
        assert_eq!(msg.len(), 6);
        let digest = eip191_personal_sign_hash_sha3(&msg);
        assert_eq!(
            hex::encode(digest),
            "1476abb745d423bf09273f1afd887d951181d25adc66c4834a70491911b7f750"
        );
    }

    #[test]
    fn positive_golden_vector_is_deterministic() {
        let inp = sample_input();
        let pre = encode_input_preimage(&inp).unwrap();
        let hash = compute_input_hash(&inp).unwrap();
        // Verify exact determinism against a second call and valid sha256:<64hex> format
        assert_eq!(pre, encode_input_preimage(&inp).unwrap());
        assert!(hash.starts_with("sha256:"));
        assert_eq!(hash.len(), 7 + 64);
    }

    #[test]
    fn rejects_unknown_fields_in_eth_sig_records() {
        let mut bad_input = serde_json::to_value(sample_input()).unwrap();
        bad_input
            .as_object_mut()
            .unwrap()
            .insert("unknown_field".to_string(), serde_json::json!(true));
        let err_in = serde_json::from_value::<EthSigInputRecord>(bad_input).unwrap_err();
        assert!(
            err_in.to_string().contains("unknown field"),
            "esperado erro de campo desconhecido em EthSigInputRecord, obtido: {err_in}"
        );

        let resp = EthSigResponseRecord {
            server_id: "eth-sig-local".into(),
            tool_id: "verify_ethereum_message".into(),
            valid: true,
            recovered_address: Some([0x11; 20]),
            error_code: String::new(),
        };
        let mut bad_resp = serde_json::to_value(resp).unwrap();
        bad_resp
            .as_object_mut()
            .unwrap()
            .insert("unknown_field".to_string(), serde_json::json!(true));
        let err_resp = serde_json::from_value::<EthSigResponseRecord>(bad_resp).unwrap_err();
        assert!(
            err_resp.to_string().contains("unknown field"),
            "esperado erro de campo desconhecido em EthSigResponseRecord, obtido: {err_resp}"
        );
    }
}

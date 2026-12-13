//! Pure offline OpenTimestamps (`.ots`) binary proof parser, commitment
//! evaluator, upgrader, and Bitcoin block header Merkle root verifier.
//!
//! Performs zero network, filesystem, or wall-clock I/O and is `wasm32`-compatible.

use sha2::{Digest as _, Sha256};
use sha3::Keccak256;

/// Standard OpenTimestamps `.ots` file header magic (31 bytes).
pub const OTS_HEADER_MAGIC: &[u8; 31] =
    b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94";

/// OpenTimestamps format major version 1.
pub const OTS_MAJOR_VERSION: u8 = 1;

/// OpenTimestamps operation tags.
pub const OP_ATTESTATION: u8 = 0x00;
pub const OP_SHA256: u8 = 0x08;
pub const OP_KECCAK256: u8 = 0x67;
pub const OP_APPEND: u8 = 0xf0;
pub const OP_PREPEND: u8 = 0xf1;
pub const OP_REVERSE: u8 = 0xf2;
pub const OP_HEXLIFY: u8 = 0xf3;
pub const OP_FORK: u8 = 0xff;

/// 8-byte attestation tag for Bitcoin block header Merkle root attestations.
pub const ATTESTATION_TAG_BITCOIN: [u8; 8] = [0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01];

/// 8-byte attestation tag for pending OTS calendar attestations.
pub const ATTESTATION_TAG_PENDING: [u8; 8] = [0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e];

const MAX_OTS_BYTES: usize = 64 * 1024;
const MAX_OP_DEPTH: usize = 256;
const MAX_FORKS: usize = 64;
const MAX_MSG_BYTES: usize = 4096;

/// A verified attestation leaf extracted by evaluating an `.ots` proof offline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OtsAttestation {
    Pending {
        uri: String,
        commitment: Vec<u8>,
    },
    BitcoinBlockHeader {
        block_height: u64,
        merkle_root: [u8; 32],
    },
    Unknown {
        tag: [u8; 8],
        commitment: Vec<u8>,
    },
}

/// Result of offline OpenTimestamps `.ots` proof evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOtsProof {
    pub file_digest: [u8; 32],
    pub attestations: Vec<OtsAttestation>,
}

impl VerifiedOtsProof {
    /// Returns the first pending calendar attestation `(uri, commitment)`, if any.
    pub fn first_pending(&self) -> Option<(&str, &[u8])> {
        self.attestations.iter().find_map(|a| match a {
            OtsAttestation::Pending { uri, commitment } => {
                Some((uri.as_str(), commitment.as_slice()))
            }
            _ => None,
        })
    }

    /// Returns the first Bitcoin block header attestation `(block_height, merkle_root)`, if any.
    pub fn first_bitcoin(&self) -> Option<(u64, [u8; 32])> {
        self.attestations.iter().find_map(|a| match a {
            OtsAttestation::BitcoinBlockHeader {
                block_height,
                merkle_root,
            } => Some((*block_height, *merkle_root)),
            _ => None,
        })
    }
}

/// Encode an unsigned integer in OTS LEB128 varuint format.
pub fn encode_varuint(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// Encode length-prefixed bytes in OTS varbytes format.
pub fn encode_varbytes(bytes: &[u8], out: &mut Vec<u8>) {
    encode_varuint(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

/// Encode a `PendingAttestation` leaf for calendar servers and tests.
pub fn encode_pending_attestation(uri: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    encode_varbytes(uri.as_bytes(), &mut payload);
    let mut out = Vec::with_capacity(1 + 8 + 4 + payload.len());
    out.push(OP_ATTESTATION);
    out.extend_from_slice(&ATTESTATION_TAG_PENDING);
    encode_varbytes(&payload, &mut out);
    out
}

/// Encode a `BitcoinBlockHeaderAttestation` leaf for calendar servers and tests.
pub fn encode_bitcoin_attestation(block_height: u64) -> Vec<u8> {
    let mut payload = Vec::new();
    encode_varuint(block_height, &mut payload);
    let mut out = Vec::with_capacity(1 + 8 + 4 + payload.len());
    out.push(OP_ATTESTATION);
    out.extend_from_slice(&ATTESTATION_TAG_BITCOIN);
    encode_varbytes(&payload, &mut out);
    out
}

/// Wrap a 32-byte SHA-256 digest and raw OTS calendar operation bytes into a
/// complete standard `.ots` binary proof.
pub fn build_ots_proof(digest: &[u8; 32], calendar_ops: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(OTS_HEADER_MAGIC.len() + 2 + 32 + calendar_ops.len());
    out.extend_from_slice(OTS_HEADER_MAGIC);
    out.push(OTS_MAJOR_VERSION);
    out.push(OP_SHA256);
    out.extend_from_slice(digest);
    out.extend_from_slice(calendar_ops);
    out
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
    forks_seen: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            forks_seen: 0,
        }
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        let b = *self
            .buf
            .get(self.pos)
            .ok_or_else(|| "unexpected EOF in OTS proof".to_string())?;
        self.pos += 1;
        Ok(b)
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "OTS length overflow".to_string())?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or_else(|| "unexpected EOF in OTS proof".to_string())?;
        self.pos = end;
        Ok(slice)
    }

    fn read_varuint(&mut self) -> Result<u64, String> {
        let mut value: u64 = 0;
        let mut shift: u32 = 0;
        loop {
            if shift >= 64 {
                return Err("OTS varuint overflow".into());
            }
            let byte = self.read_u8()?;
            let low = u64::from(byte & 0x7f);
            if shift == 63 && low > 1 {
                return Err("OTS varuint overflow".into());
            }
            value |= low << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
        }
    }

    fn read_varbytes(&mut self, max_len: usize) -> Result<&'a [u8], String> {
        let len = usize::try_from(self.read_varuint()?)
            .map_err(|_| "OTS varbytes length overflow".to_string())?;
        if len > max_len {
            return Err("OTS varbytes exceeds maximum size".into());
        }
        self.read_exact(len)
    }

    fn eval_timestamp(
        &mut self,
        msg: &[u8],
        depth: usize,
        out: &mut Vec<OtsAttestation>,
    ) -> Result<(), String> {
        if depth > MAX_OP_DEPTH {
            return Err("OTS operation depth exceeds limit".into());
        }
        if msg.len() > MAX_MSG_BYTES {
            return Err("OTS intermediate digest exceeds limit".into());
        }

        let mut tag = self.read_u8()?;
        while tag == OP_FORK {
            self.forks_seen += 1;
            if self.forks_seen > MAX_FORKS {
                return Err("OTS fork count exceeds limit".into());
            }
            let branch_tag = self.read_u8()?;
            self.eval_op(branch_tag, msg, depth + 1, out)?;
            tag = self.read_u8()?;
        }
        self.eval_op(tag, msg, depth + 1, out)
    }

    fn eval_op(
        &mut self,
        tag: u8,
        msg: &[u8],
        depth: usize,
        out: &mut Vec<OtsAttestation>,
    ) -> Result<(), String> {
        if depth > MAX_OP_DEPTH {
            return Err("OTS operation depth exceeds limit".into());
        }
        match tag {
            OP_ATTESTATION => {
                let raw_tag = self.read_exact(8)?;
                let mut att_tag = [0u8; 8];
                att_tag.copy_from_slice(raw_tag);
                let payload = self.read_varbytes(1024)?;
                if att_tag == ATTESTATION_TAG_BITCOIN {
                    let mut pcur = Cursor::new(payload);
                    let block_height = pcur.read_varuint()?;
                    if pcur.pos != payload.len() {
                        return Err("trailing bytes in BitcoinBlockHeaderAttestation".into());
                    }
                    let merkle_root: [u8; 32] = msg.try_into().map_err(|_| {
                        "BitcoinBlockHeaderAttestation commitment must be 32 bytes".to_string()
                    })?;
                    out.push(OtsAttestation::BitcoinBlockHeader {
                        block_height,
                        merkle_root,
                    });
                } else if att_tag == ATTESTATION_TAG_PENDING {
                    let mut pcur = Cursor::new(payload);
                    let uri_bytes = pcur.read_varbytes(512)?;
                    if pcur.pos != payload.len() {
                        return Err("trailing bytes in PendingAttestation".into());
                    }
                    let uri = std::str::from_utf8(uri_bytes)
                        .map_err(|_| "PendingAttestation URI is not UTF-8".to_string())?
                        .to_string();
                    if uri.trim().is_empty() {
                        return Err("PendingAttestation URI must not be empty".into());
                    }
                    out.push(OtsAttestation::Pending {
                        uri,
                        commitment: msg.to_vec(),
                    });
                } else {
                    out.push(OtsAttestation::Unknown {
                        tag: att_tag,
                        commitment: msg.to_vec(),
                    });
                }
                Ok(())
            }
            OP_SHA256 => {
                let next: [u8; 32] = Sha256::digest(msg).into();
                self.eval_timestamp(&next, depth, out)
            }
            OP_KECCAK256 => {
                let next: [u8; 32] = Keccak256::digest(msg).into();
                self.eval_timestamp(&next, depth, out)
            }
            OP_APPEND => {
                let arg = self.read_varbytes(MAX_MSG_BYTES)?;
                if msg.len() + arg.len() > MAX_MSG_BYTES {
                    return Err("OTS append exceeds maximum message size".into());
                }
                let mut next = Vec::with_capacity(msg.len() + arg.len());
                next.extend_from_slice(msg);
                next.extend_from_slice(arg);
                self.eval_timestamp(&next, depth, out)
            }
            OP_PREPEND => {
                let arg = self.read_varbytes(MAX_MSG_BYTES)?;
                if msg.len() + arg.len() > MAX_MSG_BYTES {
                    return Err("OTS prepend exceeds maximum message size".into());
                }
                let mut next = Vec::with_capacity(arg.len() + msg.len());
                next.extend_from_slice(arg);
                next.extend_from_slice(msg);
                self.eval_timestamp(&next, depth, out)
            }
            OP_REVERSE => {
                let mut next = msg.to_vec();
                next.reverse();
                self.eval_timestamp(&next, depth, out)
            }
            OP_HEXLIFY => {
                if msg.len() * 2 > MAX_MSG_BYTES {
                    return Err("OTS hexlify exceeds maximum message size".into());
                }
                let next = hex::encode(msg).into_bytes();
                self.eval_timestamp(&next, depth, out)
            }
            other => Err(format!("unsupported OTS operation tag 0x{other:02x}")),
        }
    }
}

/// Verify an OpenTimestamps `.ots` binary proof offline against `expected_digest`.
///
/// Validates the header magic, version, SHA-256 digest binding, and evaluates all
/// operations to extract verified pending or Bitcoin block header attestations.
pub fn verify_ots_proof(
    ots_bytes: &[u8],
    expected_digest: &[u8; 32],
) -> Result<VerifiedOtsProof, String> {
    if ots_bytes.is_empty() || ots_bytes.len() > MAX_OTS_BYTES {
        return Err("OTS proof empty or exceeds size limit".into());
    }
    let mut cur = Cursor::new(ots_bytes);
    let magic = cur.read_exact(OTS_HEADER_MAGIC.len())?;
    if magic != OTS_HEADER_MAGIC {
        return Err("invalid OTS header magic".into());
    }
    let version = cur.read_varuint()?;
    if version != u64::from(OTS_MAJOR_VERSION) {
        return Err(format!("unsupported OTS version {version}"));
    }
    let hash_op = cur.read_u8()?;
    if hash_op != OP_SHA256 {
        return Err(format!(
            "unsupported OTS file hash op 0x{hash_op:02x} (expected SHA-256 0x08)"
        ));
    }
    let digest_slice = cur.read_exact(32)?;
    let mut file_digest = [0u8; 32];
    file_digest.copy_from_slice(digest_slice);
    if &file_digest != expected_digest {
        return Err("OTS proof file digest does not match expected checkpoint digest".into());
    }

    let mut attestations = Vec::new();
    cur.eval_timestamp(&file_digest, 0, &mut attestations)?;
    if cur.pos != ots_bytes.len() {
        return Err("trailing bytes after OTS timestamp tree".into());
    }
    if attestations.is_empty() {
        return Err("OTS proof contains no attestations".into());
    }
    Ok(VerifiedOtsProof {
        file_digest,
        attestations,
    })
}

/// Upgrade an `.ots` proof by replacing a `PendingAttestation` leaf whose
/// intermediate commitment equals `pending_commitment` with `upgraded_ops`
/// returned by the OTS calendar's `GET /timestamp/{commitment_hex}` endpoint.
pub fn upgrade_ots_proof(
    ots_bytes: &[u8],
    pending_commitment: &[u8],
    upgraded_ops: &[u8],
) -> Result<Vec<u8>, String> {
    if ots_bytes.is_empty() || ots_bytes.len() > MAX_OTS_BYTES {
        return Err("OTS proof empty or exceeds size limit".into());
    }
    if upgraded_ops.is_empty() || upgraded_ops.len() > MAX_OTS_BYTES {
        return Err("upgraded OTS ops empty or exceed size limit".into());
    }
    let mut cur = Cursor::new(ots_bytes);
    let magic = cur.read_exact(OTS_HEADER_MAGIC.len())?;
    if magic != OTS_HEADER_MAGIC {
        return Err("invalid OTS header magic".into());
    }
    let version = cur.read_varuint()?;
    if version != u64::from(OTS_MAJOR_VERSION) {
        return Err(format!("unsupported OTS version {version}"));
    }
    let hash_op = cur.read_u8()?;
    if hash_op != OP_SHA256 {
        return Err("unsupported OTS file hash op".into());
    }
    let digest_slice = cur.read_exact(32)?;
    let mut file_digest = [0u8; 32];
    file_digest.copy_from_slice(digest_slice);

    let mut replaced = false;
    let mut new_ops = Vec::with_capacity(ots_bytes.len() + upgraded_ops.len());
    rewrite_timestamp(
        &mut cur,
        &file_digest,
        pending_commitment,
        upgraded_ops,
        0,
        &mut replaced,
        &mut new_ops,
    )?;
    if cur.pos != ots_bytes.len() {
        return Err("trailing bytes after OTS timestamp tree".into());
    }
    if !replaced {
        return Err("pending commitment not found in OTS proof".into());
    }
    let upgraded = build_ots_proof(&file_digest, &new_ops);
    // Verify the upgraded proof offline before returning it.
    verify_ots_proof(&upgraded, &file_digest)?;
    Ok(upgraded)
}

fn rewrite_timestamp(
    cur: &mut Cursor<'_>,
    msg: &[u8],
    target_commitment: &[u8],
    replacement_ops: &[u8],
    depth: usize,
    replaced: &mut bool,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if depth > MAX_OP_DEPTH {
        return Err("OTS operation depth exceeds limit".into());
    }
    let mut tag = cur.read_u8()?;
    while tag == OP_FORK {
        cur.forks_seen += 1;
        if cur.forks_seen > MAX_FORKS {
            return Err("OTS fork count exceeds limit".into());
        }
        out.push(OP_FORK);
        let branch_tag = cur.read_u8()?;
        rewrite_op(
            cur,
            branch_tag,
            msg,
            target_commitment,
            replacement_ops,
            depth + 1,
            replaced,
            out,
        )?;
        tag = cur.read_u8()?;
    }
    rewrite_op(
        cur,
        tag,
        msg,
        target_commitment,
        replacement_ops,
        depth + 1,
        replaced,
        out,
    )
}

#[allow(clippy::too_many_arguments)]
fn rewrite_op(
    cur: &mut Cursor<'_>,
    tag: u8,
    msg: &[u8],
    target_commitment: &[u8],
    replacement_ops: &[u8],
    depth: usize,
    replaced: &mut bool,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    match tag {
        OP_ATTESTATION => {
            let start = cur.pos - 1;
            let raw_tag = cur.read_exact(8)?;
            let _payload = cur.read_varbytes(1024)?;
            let end = cur.pos;
            if raw_tag == ATTESTATION_TAG_PENDING && msg == target_commitment {
                out.extend_from_slice(replacement_ops);
                *replaced = true;
            } else {
                out.extend_from_slice(&cur.buf[start..end]);
            }
            Ok(())
        }
        OP_SHA256 => {
            out.push(OP_SHA256);
            let next: [u8; 32] = Sha256::digest(msg).into();
            rewrite_timestamp(
                cur,
                &next,
                target_commitment,
                replacement_ops,
                depth,
                replaced,
                out,
            )
        }
        OP_KECCAK256 => {
            out.push(OP_KECCAK256);
            let next: [u8; 32] = Keccak256::digest(msg).into();
            rewrite_timestamp(
                cur,
                &next,
                target_commitment,
                replacement_ops,
                depth,
                replaced,
                out,
            )
        }
        OP_APPEND => {
            out.push(OP_APPEND);
            let arg = cur.read_varbytes(MAX_MSG_BYTES)?;
            encode_varbytes(arg, out);
            let mut next = Vec::with_capacity(msg.len() + arg.len());
            next.extend_from_slice(msg);
            next.extend_from_slice(arg);
            rewrite_timestamp(
                cur,
                &next,
                target_commitment,
                replacement_ops,
                depth,
                replaced,
                out,
            )
        }
        OP_PREPEND => {
            out.push(OP_PREPEND);
            let arg = cur.read_varbytes(MAX_MSG_BYTES)?;
            encode_varbytes(arg, out);
            let mut next = Vec::with_capacity(arg.len() + msg.len());
            next.extend_from_slice(arg);
            next.extend_from_slice(msg);
            rewrite_timestamp(
                cur,
                &next,
                target_commitment,
                replacement_ops,
                depth,
                replaced,
                out,
            )
        }
        OP_REVERSE => {
            out.push(OP_REVERSE);
            let mut next = msg.to_vec();
            next.reverse();
            rewrite_timestamp(
                cur,
                &next,
                target_commitment,
                replacement_ops,
                depth,
                replaced,
                out,
            )
        }
        OP_HEXLIFY => {
            out.push(OP_HEXLIFY);
            let next = hex::encode(msg).into_bytes();
            rewrite_timestamp(
                cur,
                &next,
                target_commitment,
                replacement_ops,
                depth,
                replaced,
                out,
            )
        }
        other => Err(format!("unsupported OTS operation tag 0x{other:02x}")),
    }
}

/// Verify that a verified `.ots` proof contains a `BitcoinBlockHeaderAttestation`
/// whose computed Merkle root matches bytes `36..68` of an 80-byte Bitcoin block header.
pub fn verify_ots_against_bitcoin_header(
    verified: &VerifiedOtsProof,
    bitcoin_header: &[u8; 80],
) -> Result<u64, String> {
    let header_merkle_root = &bitcoin_header[36..68];
    for att in &verified.attestations {
        if let OtsAttestation::BitcoinBlockHeader {
            block_height,
            merkle_root,
        } = att
        {
            if merkle_root.as_slice() == header_merkle_root {
                return Ok(*block_height);
            }
        }
    }
    Err("OTS proof has no BitcoinBlockHeaderAttestation matching header merkle root".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_calendar_ops(nonce: &[u8], calendar_uri: &str) -> Vec<u8> {
        let mut ops = Vec::new();
        ops.push(OP_APPEND);
        encode_varbytes(nonce, &mut ops);
        ops.push(OP_SHA256);
        ops.extend_from_slice(&encode_pending_attestation(calendar_uri));
        ops
    }

    #[test]
    fn ots_pending_and_upgraded_bitcoin_proof_verify_offline() {
        let digest = [0x42u8; 32];
        let nonce = [0x11u8; 16];
        let calendar_uri = "https://alice.btc.calendar.opentimestamps.org";
        let ops = sample_calendar_ops(&nonce, calendar_uri);
        let ots_pending = build_ots_proof(&digest, &ops);

        let verified_pending =
            verify_ots_proof(&ots_pending, &digest).expect("pending OTS must verify");
        let (uri, commitment) = verified_pending
            .first_pending()
            .expect("must have pending attestation");
        assert_eq!(uri, calendar_uri);
        assert_eq!(commitment.len(), 32);

        // Wrong digest rejected.
        let mut wrong = digest;
        wrong[0] ^= 1;
        assert!(verify_ots_proof(&ots_pending, &wrong).is_err());

        // Upgrade pending commitment with a sibling prepend + sha256 + Bitcoin block attestation.
        let sibling = [0x99u8; 32];
        let mut upgrade_ops = Vec::new();
        upgrade_ops.push(OP_PREPEND);
        encode_varbytes(&sibling, &mut upgrade_ops);
        upgrade_ops.push(OP_SHA256);
        upgrade_ops.extend_from_slice(&encode_bitcoin_attestation(890_123));

        let upgraded = upgrade_ots_proof(&ots_pending, commitment, &upgrade_ops)
            .expect("upgrade must succeed");
        let verified_upgraded =
            verify_ots_proof(&upgraded, &digest).expect("upgraded OTS must verify");
        assert!(verified_upgraded.first_pending().is_none());
        let (height, merkle_root) = verified_upgraded
            .first_bitcoin()
            .expect("must have bitcoin attestation");
        assert_eq!(height, 890_123);

        // Verify expected Merkle root matches SHA256(sibling || SHA256(digest || nonce)).
        let mut expected_step1 = Vec::new();
        expected_step1.extend_from_slice(&digest);
        expected_step1.extend_from_slice(&nonce);
        let c1: [u8; 32] = Sha256::digest(&expected_step1).into();
        let mut expected_step2 = Vec::new();
        expected_step2.extend_from_slice(&sibling);
        expected_step2.extend_from_slice(&c1);
        let expected_root: [u8; 32] = Sha256::digest(&expected_step2).into();
        assert_eq!(merkle_root, expected_root);

        // Verify against an 80-byte Bitcoin header.
        let mut header = [0u8; 80];
        header[36..68].copy_from_slice(&expected_root);
        assert_eq!(
            verify_ots_against_bitcoin_header(&verified_upgraded, &header).unwrap(),
            890_123
        );
        header[36] ^= 1;
        assert!(verify_ots_against_bitcoin_header(&verified_upgraded, &header).is_err());
    }

    #[test]
    fn ots_rejects_malformed_or_truncated_proofs() {
        let digest = [0xaa; 32];
        assert!(verify_ots_proof(&[], &digest).is_err());
        assert!(verify_ots_proof(b"not-ots", &digest).is_err());
        let valid = build_ots_proof(&digest, &encode_bitcoin_attestation(100));
        assert!(verify_ots_proof(&valid[..valid.len() - 1], &digest).is_err());
        let mut trailing = valid.clone();
        trailing.push(0x00);
        assert!(verify_ots_proof(&trailing, &digest).is_err());
    }
}

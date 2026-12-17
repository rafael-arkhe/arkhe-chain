//! Offline, deterministic C2PA JUMBF extraction, assertion-hash validation,
//! hard-binding (`c2pa.hash.data`) verification, and COSE_Sign1/X.509 chain
//! verification for media assets (JPEG, PNG, WebP, raw JUMBF).
//!
//! No network calls, OCSP fetches, or remote manifest fetches are ever performed.

use crate::c2pa::cose::{
    alg_name, cose_sig_structure, decode_cbor_asset, encode_cbor, encode_cose_protected_header,
    encode_cose_sign1, parse_cose_sign1_asset, parse_pem_trust_anchors, verify_cose_and_x509,
    CborValue,
};
use crate::cbor::canonical::encode_json;
use crate::error::VerifyError;
use sha2::{Digest, Sha256, Sha384, Sha512};

const MAX_JUMBF_DEPTH: usize = 16;
const MAX_JUMBF_BOXES: usize = 512;
const MAX_EXCLUSIONS: usize = 64;

/// C2PA Manifest Store JUMBF Description UUID (`c2pa`): 63327061-0011-0010-8000-00aa00389b71
const UUID_C2PA_STORE: [u8; 16] = [
    0x63, 0x32, 0x70, 0x61, 0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
];
/// C2PA Manifest JUMBF Description UUID (`c2ma`): 63326d61-0011-0010-8000-00aa00389b71
const UUID_C2PA_MANIFEST: [u8; 16] = [
    0x63, 0x32, 0x6d, 0x61, 0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
];
/// C2PA Assertion Store JUMBF Description UUID (`c2as`): 63326173-0011-0010-8000-00aa00389b71
const UUID_C2PA_ASSERTIONS: [u8; 16] = [
    0x63, 0x32, 0x61, 0x73, 0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
];
/// C2PA Claim JUMBF Description UUID (`c2cl`): 6332636c-0011-0010-8000-00aa00389b71
const UUID_C2PA_CLAIM: [u8; 16] = [
    0x63, 0x32, 0x63, 0x6c, 0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
];
/// C2PA Claim v2 alternate UUID (`c2c2`): 63326332-0011-0010-8000-00aa00389b71
const UUID_C2PA_CLAIM_V2: [u8; 16] = [
    0x63, 0x32, 0x63, 0x32, 0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
];
/// C2PA Signature JUMBF Description UUID (`c2cs`): 63326373-0011-0010-8000-00aa00389b71
const UUID_C2PA_SIGNATURE: [u8; 16] = [
    0x63, 0x32, 0x63, 0x73, 0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
];
/// CBOR Content Type JUMBF Description UUID (`cbor`): 63626f72-0011-0010-8000-00aa00389b71
const UUID_CBOR: [u8; 16] = [
    0x63, 0x62, 0x6f, 0x72, 0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
];

#[derive(Debug, Clone)]
pub struct AssetVerificationOutcome {
    pub status: String,
    pub c2pa_standard_validation: String,
    pub provenance_verification: String,
    pub manifest_label: Option<String>,
    pub signer_subject: Option<String>,
    pub issuer: Option<String>,
    pub signature_algorithm: Option<String>,
    pub claim_canonical_sha256: Option<String>,
    pub claim_cbor_sha256: Option<String>,
    pub trust_chain_valid: bool,
    pub findings: Vec<String>,
}

impl AssetVerificationOutcome {
    fn invalid(
        manifest_label: Option<String>,
        signer_subject: Option<String>,
        issuer: Option<String>,
        signature_algorithm: Option<String>,
        finding: String,
    ) -> Self {
        Self {
            status: "C2PA_STANDARD_INVALID".into(),
            c2pa_standard_validation: "INVALID".into(),
            provenance_verification: "FAILED".into(),
            manifest_label,
            signer_subject,
            issuer,
            signature_algorithm,
            claim_canonical_sha256: None,
            claim_cbor_sha256: None,
            trust_chain_valid: false,
            findings: vec![finding],
        }
    }

    fn untrusted(
        manifest_label: Option<String>,
        signer_subject: Option<String>,
        issuer: Option<String>,
        signature_algorithm: Option<String>,
        findings: Vec<String>,
    ) -> Self {
        Self {
            status: "TRUST_ROOT_REJECTED".into(),
            c2pa_standard_validation: "UNTRUSTED".into(),
            provenance_verification: "FAILED".into(),
            manifest_label,
            signer_subject,
            issuer,
            signature_algorithm,
            claim_canonical_sha256: None,
            claim_cbor_sha256: None,
            trust_chain_valid: false,
            findings,
        }
    }
}

#[derive(Debug, Clone)]
struct ExtractedJumbf {
    jumbf_bytes: Vec<u8>,
    container_ranges: Vec<(usize, usize)>,
}

#[derive(Debug, Clone)]
struct RawBox<'a> {
    tbox: [u8; 4],
    body: &'a [u8],
}

#[derive(Debug, Clone)]
struct JumbfDesc {
    type_uuid: [u8; 16],
    label: Option<String>,
}

#[derive(Debug, Clone)]
struct JumbfSuperbox<'a> {
    desc: JumbfDesc,
    raw_body: &'a [u8],
    children: Vec<RawBox<'a>>,
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn parse_raw_boxes<'a>(buf: &'a [u8], box_counter: &mut usize) -> Result<Vec<RawBox<'a>>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        if pos + 8 > buf.len() {
            return Err("truncated ISO/JUMBF box header".into());
        }
        *box_counter += 1;
        if *box_counter > MAX_JUMBF_BOXES {
            return Err("JUMBF box count exceeds maximum limit".into());
        }
        let lbox = u32::from_be_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]);
        let tbox = [buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]];
        let (total_len, hdr_len) = match lbox {
            0 => (buf.len() - pos, 8usize),
            1 => {
                if pos + 16 > buf.len() {
                    return Err("truncated ISO/JUMBF extended box header".into());
                }
                let xlbox = u64::from_be_bytes([
                    buf[pos + 8],
                    buf[pos + 9],
                    buf[pos + 10],
                    buf[pos + 11],
                    buf[pos + 12],
                    buf[pos + 13],
                    buf[pos + 14],
                    buf[pos + 15],
                ]);
                let total = usize::try_from(xlbox)
                    .map_err(|_| "JUMBF extended box length overflow".to_string())?;
                if total < 16 {
                    return Err("invalid JUMBF extended box length (< 16)".into());
                }
                (total, 16usize)
            }
            n if n >= 8 => (n as usize, 8usize),
            _ => return Err("invalid JUMBF box length (< 8)".into()),
        };
        let end = pos
            .checked_add(total_len)
            .ok_or_else(|| "JUMBF box end overflow".to_string())?;
        if end > buf.len() {
            return Err("JUMBF box extends past container bounds".into());
        }
        out.push(RawBox {
            tbox,
            body: &buf[pos + hdr_len..end],
        });
        pos = end;
    }
    Ok(out)
}

fn parse_jumd(body: &[u8]) -> Result<JumbfDesc, String> {
    if body.len() < 17 {
        return Err("truncated jumd description box".into());
    }
    let mut type_uuid = [0u8; 16];
    type_uuid.copy_from_slice(&body[..16]);
    let toggles = body[16];
    let mut pos = 17usize;
    let label = if (toggles & 0x02) != 0 {
        let rel_nul = body[pos..]
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| "unterminated label in jumd box".to_string())?;
        let s = std::str::from_utf8(&body[pos..pos + rel_nul])
            .map_err(|_| "jumd label is not valid UTF-8".to_string())?
            .to_string();
        pos += rel_nul + 1;
        Some(s)
    } else {
        None
    };
    if (toggles & 0x04) != 0 {
        if pos + 4 > body.len() {
            return Err("truncated jumd id field".into());
        }
        pos += 4;
    }
    if (toggles & 0x08) != 0 && pos + 32 > body.len() {
        return Err("truncated jumd signature field".into());
    }
    Ok(JumbfDesc { type_uuid, label })
}

fn parse_superbox<'a>(
    raw_body: &'a [u8],
    depth: usize,
    box_counter: &mut usize,
) -> Result<JumbfSuperbox<'a>, String> {
    if depth > MAX_JUMBF_DEPTH {
        return Err("JUMBF nesting depth exceeds limit".into());
    }
    let boxes = parse_raw_boxes(raw_body, box_counter)?;
    let Some(first) = boxes.first() else {
        return Err("empty JUMBF superbox".into());
    };
    if &first.tbox != b"jumd" {
        return Err("JUMBF superbox missing leading jumd box".into());
    }
    let desc = parse_jumd(first.body)?;
    Ok(JumbfSuperbox {
        desc,
        raw_body,
        children: boxes[1..].to_vec(),
    })
}

fn is_c2pa_store_jumbf(jumbf_bytes: &[u8]) -> bool {
    let mut counter = 0usize;
    let Ok(boxes) = parse_raw_boxes(jumbf_bytes, &mut counter) else {
        return false;
    };
    let Some(first) = boxes.first() else {
        return false;
    };
    if &first.tbox != b"jumb" {
        return false;
    }
    let Ok(sb) = parse_superbox(first.body, 0, &mut counter) else {
        return false;
    };
    sb.desc.type_uuid == UUID_C2PA_STORE
}

fn extract_jumbf_from_jpeg(asset: &[u8]) -> Result<ExtractedJumbf, String> {
    if asset.len() < 4 || asset[0] != 0xFF || asset[1] != 0xD8 {
        return Err("asset is not a valid JPEG (missing SOI marker)".into());
    }
    type JpegXtSegment<'a> = (u32, usize, usize, &'a [u8]);
    // Map box instance En -> Vec<(Z, seg_start, seg_end, box_chunk_bytes)>
    let mut groups: std::collections::BTreeMap<u16, Vec<JpegXtSegment<'_>>> =
        std::collections::BTreeMap::new();

    let mut pos = 2usize;
    while pos + 2 <= asset.len() {
        if asset[pos] != 0xFF {
            return Err(format!("invalid JPEG marker prefix at offset {pos}"));
        }
        // Skip fill 0xFF bytes
        while pos + 1 < asset.len() && asset[pos + 1] == 0xFF {
            pos += 1;
        }
        if pos + 2 > asset.len() {
            break;
        }
        let marker = asset[pos + 1];
        if marker == 0xD9 || marker == 0xDA {
            // EOI or SOS (entropy-coded scan follows)
            break;
        }
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
            pos += 2;
            continue;
        }
        if pos + 4 > asset.len() {
            return Err("truncated JPEG segment length".into());
        }
        let seg_len = u16::from_be_bytes([asset[pos + 2], asset[pos + 3]]) as usize;
        if seg_len < 2 {
            return Err("invalid JPEG segment length (< 2)".into());
        }
        let seg_end = pos
            .checked_add(2 + seg_len)
            .ok_or_else(|| "JPEG segment length overflow".to_string())?;
        if seg_end > asset.len() {
            return Err("JPEG segment extends past end of asset".into());
        }
        if marker == 0xEB {
            // APP11 JPEG XT box segment
            let payload = &asset[pos + 4..seg_end];
            if payload.len() >= 16 && &payload[0..2] == b"JP" {
                let en = u16::from_be_bytes([payload[2], payload[3]]);
                let z = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
                let box_part = &payload[8..];
                groups
                    .entry(en)
                    .or_default()
                    .push((z, pos, seg_end, box_part));
            }
        }
        pos = seg_end;
    }

    for (_en, mut segments) in groups {
        segments.sort_by_key(|(z, _, _, _)| *z);
        let mut reassembled = Vec::new();
        let mut ranges = Vec::new();
        for (idx, (z, seg_start, seg_end, chunk)) in segments.into_iter().enumerate() {
            ranges.push((seg_start, seg_end));
            if idx == 0 {
                if z != 1 {
                    return Err("JPEG APP11 JUMBF sequence does not start at Z=1".into());
                }
                reassembled.extend_from_slice(chunk);
            } else {
                // Per ISO/IEC 18477-3, continuation packets (Z > 1) repeat LBox + TBox (+ XLBox if LBox == 1)
                if chunk.len() < 8 {
                    return Err("truncated JPEG APP11 continuation packet".into());
                }
                let lbox = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                let hdr_len = if lbox == 1 { 16 } else { 8 };
                if chunk.len() < hdr_len {
                    return Err("truncated JPEG APP11 extended continuation header".into());
                }
                reassembled.extend_from_slice(&chunk[hdr_len..]);
            }
        }
        if is_c2pa_store_jumbf(&reassembled) {
            return Ok(ExtractedJumbf {
                jumbf_bytes: reassembled,
                container_ranges: ranges,
            });
        }
    }

    Err("no C2PA JUMBF manifest store found in JPEG APP11 segments".into())
}

fn extract_jumbf_from_png(asset: &[u8]) -> Result<ExtractedJumbf, String> {
    const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if asset.len() < 8 || &asset[..8] != PNG_SIG {
        return Err("asset is not a valid PNG".into());
    }
    let mut pos = 8usize;
    while pos + 12 <= asset.len() {
        let len = u32::from_be_bytes([asset[pos], asset[pos + 1], asset[pos + 2], asset[pos + 3]])
            as usize;
        let chunk_type = &asset[pos + 4..pos + 8];
        let chunk_end = pos
            .checked_add(12)
            .and_then(|v| v.checked_add(len))
            .ok_or_else(|| "PNG chunk length overflow".to_string())?;
        if chunk_end > asset.len() {
            return Err("PNG chunk extends past end of asset".into());
        }
        if chunk_type == b"caBX" {
            let data = &asset[pos + 8..pos + 8 + len];
            if is_c2pa_store_jumbf(data) {
                return Ok(ExtractedJumbf {
                    jumbf_bytes: data.to_vec(),
                    container_ranges: vec![(pos, chunk_end)],
                });
            }
        }
        pos = chunk_end;
    }
    Err("no C2PA caBX chunk found in PNG".into())
}

fn extract_jumbf_from_webp(asset: &[u8]) -> Result<ExtractedJumbf, String> {
    if asset.len() < 12 || &asset[0..4] != b"RIFF" || &asset[8..12] != b"WEBP" {
        return Err("asset is not a valid WebP".into());
    }
    let mut pos = 12usize;
    while pos + 8 <= asset.len() {
        let fourcc = &asset[pos..pos + 4];
        let len = u32::from_le_bytes([
            asset[pos + 4],
            asset[pos + 5],
            asset[pos + 6],
            asset[pos + 7],
        ]) as usize;
        let padded_len = len
            .checked_add(len & 1)
            .ok_or_else(|| "WebP chunk overflow".to_string())?;
        let chunk_end = pos
            .checked_add(8)
            .and_then(|v| v.checked_add(padded_len))
            .ok_or_else(|| "WebP chunk end overflow".to_string())?;
        if chunk_end > asset.len() {
            return Err("WebP chunk extends past end of asset".into());
        }
        if fourcc == b"C2PA" {
            let data = &asset[pos + 8..pos + 8 + len];
            if is_c2pa_store_jumbf(data) {
                return Ok(ExtractedJumbf {
                    jumbf_bytes: data.to_vec(),
                    container_ranges: vec![(pos, chunk_end)],
                });
            }
        }
        pos = chunk_end;
    }
    Err("no C2PA chunk found in WebP".into())
}

fn extract_jumbf_from_asset(asset: &[u8], mime_type: &str) -> Result<ExtractedJumbf, String> {
    match mime_type.trim().to_ascii_lowercase().as_str() {
        "image/jpeg" | "image/jpg" => extract_jumbf_from_jpeg(asset),
        "image/png" => extract_jumbf_from_png(asset),
        "image/webp" => extract_jumbf_from_webp(asset),
        "application/c2pa" | "application/x-c2pa-manifest-store" => {
            if is_c2pa_store_jumbf(asset) {
                Ok(ExtractedJumbf {
                    jumbf_bytes: asset.to_vec(),
                    container_ranges: vec![(0, asset.len())],
                })
            } else {
                Err("raw asset is not a valid C2PA JUMBF manifest store".into())
            }
        }
        other => Err(format!(
            "unsupported media mime_type for offline C2PA verification: {other}"
        )),
    }
}

fn map_get<'a>(entries: &'a [(CborValue, CborValue)], key: &str) -> Option<&'a CborValue> {
    entries
        .iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .map(|(_, v)| v)
}

fn compute_hash(alg: &str, slices: &[&[u8]]) -> Result<Vec<u8>, String> {
    match alg.to_ascii_lowercase().as_str() {
        "sha256" => {
            let mut h = Sha256::new();
            for s in slices {
                h.update(s);
            }
            Ok(h.finalize().to_vec())
        }
        "sha384" => {
            let mut h = Sha384::new();
            for s in slices {
                h.update(s);
            }
            Ok(h.finalize().to_vec())
        }
        "sha512" => {
            let mut h = Sha512::new();
            for s in slices {
                h.update(s);
            }
            Ok(h.finalize().to_vec())
        }
        other => Err(format!("unsupported C2PA hash algorithm: {other}")),
    }
}

fn assertion_label_from_uri(uri: &str) -> Option<&str> {
    // Handles both "self#jumbf=c2pa.assertions/c2pa.hash.data"
    // and "self#jumbf=/c2pa/<manifest>/c2pa.assertions/c2pa.hash.data"
    let (_, after) = uri.split_once("c2pa.assertions/")?;
    if after.is_empty() {
        None
    } else {
        Some(after)
    }
}

fn verify_hard_binding_hash_data(
    asset: &[u8],
    container_ranges: &[(usize, usize)],
    hash_data_cbor: &[u8],
    default_alg: &str,
) -> Result<(), String> {
    let val = decode_cbor_asset(hash_data_cbor, false)
        .map_err(|e| format!("failed to decode c2pa.hash.data CBOR: {e}"))?;
    let map = val
        .as_map()
        .ok_or_else(|| "c2pa.hash.data must be a CBOR map".to_string())?;

    let alg = map_get(map, "alg")
        .and_then(CborValue::as_text)
        .unwrap_or(default_alg);
    let expected_hash = map_get(map, "hash")
        .and_then(CborValue::as_bytes)
        .ok_or_else(|| "c2pa.hash.data missing hash byte string".to_string())?;
    let exclusions_val = map_get(map, "exclusions")
        .and_then(CborValue::as_array)
        .ok_or_else(|| "c2pa.hash.data missing exclusions array".to_string())?;
    if exclusions_val.is_empty() || exclusions_val.len() > MAX_EXCLUSIONS {
        return Err("c2pa.hash.data exclusions must contain between 1 and 64 ranges".into());
    }

    let mut exclusions: Vec<(usize, usize)> = Vec::with_capacity(exclusions_val.len());
    for item in exclusions_val {
        let emap = item
            .as_map()
            .ok_or_else(|| "c2pa.hash.data exclusion entry must be a map".to_string())?;
        let start = map_get(emap, "start")
            .and_then(CborValue::as_u64)
            .ok_or_else(|| "c2pa.hash.data exclusion missing start".to_string())?;
        let length = map_get(emap, "length")
            .and_then(CborValue::as_u64)
            .ok_or_else(|| "c2pa.hash.data exclusion missing length".to_string())?;
        let start_usize =
            usize::try_from(start).map_err(|_| "exclusion start overflow".to_string())?;
        let len_usize =
            usize::try_from(length).map_err(|_| "exclusion length overflow".to_string())?;
        let end_usize = start_usize
            .checked_add(len_usize)
            .ok_or_else(|| "exclusion end overflow".to_string())?;
        if end_usize > asset.len() {
            return Err("c2pa.hash.data exclusion extends past asset bounds".into());
        }
        // Fail closed if an exclusion covers bytes outside the extracted JUMBF manifest container.
        let covered_by_jumbf = container_ranges
            .iter()
            .any(|&(c_start, c_end)| start_usize >= c_start && end_usize <= c_end);
        if !covered_by_jumbf {
            return Err(
                "c2pa.hash.data exclusion range falls outside the C2PA JUMBF manifest segment"
                    .into(),
            );
        }
        exclusions.push((start_usize, end_usize));
    }

    exclusions.sort_by_key(|&(s, _)| s);
    for w in exclusions.windows(2) {
        if w[0].1 > w[1].0 {
            return Err("c2pa.hash.data exclusions overlap".into());
        }
    }

    // Build slices of asset bytes outside the excluded JUMBF ranges
    let mut slices: Vec<&[u8]> = Vec::new();
    let mut cursor = 0usize;
    let mut hashed_len = 0usize;
    for (ex_start, ex_end) in exclusions {
        if ex_start > cursor {
            let slice = &asset[cursor..ex_start];
            hashed_len += slice.len();
            slices.push(slice);
        }
        cursor = ex_end;
    }
    if cursor < asset.len() {
        let slice = &asset[cursor..];
        hashed_len += slice.len();
        slices.push(slice);
    }
    if hashed_len == 0 {
        return Err("c2pa.hash.data excludes the entire asset".into());
    }

    let computed = compute_hash(alg, &slices)?;
    if !ct_eq(&computed, expected_hash) {
        return Err("c2pa.hash.data asset hard-binding digest mismatch (asset tampered)".into());
    }
    Ok(())
}

/// Offline, fail-closed verification of a C2PA-signed media asset (JPEG, PNG, WebP)
/// against caller-supplied PEM trust anchors at `evaluation_time_unix`.
///
/// Performs:
/// 1. JUMBF manifest store extraction from the container format.
/// 2. Active manifest discovery (`c2ma`), claim (`c2pa.claim` / `c2pa.claim.v2`),
///    assertion store (`c2pa.assertions`), and signature (`c2pa.signature`) parsing.
/// 3. Assertion hash verification for every assertion referenced in the claim.
/// 4. Hard-binding (`c2pa.hash.data`) asset digest verification with bounded JUMBF exclusions.
/// 5. COSE_Sign1 cryptographic signature verification (ES256, ES384, EdDSA, PS256)
///    over the raw claim CBOR bytes.
/// 6. RFC 5280 X.509 certificate chain validation against caller-supplied PEM trust anchors.
pub fn verify_c2pa_asset_offline(
    asset_bytes: &[u8],
    mime_type: &str,
    trust_anchors_pem: &str,
    evaluation_time_unix: u64,
) -> Result<AssetVerificationOutcome, VerifyError> {
    let anchors = parse_pem_trust_anchors(trust_anchors_pem)?;

    let extracted = match extract_jumbf_from_asset(asset_bytes, mime_type) {
        Ok(e) => e,
        Err(reason) => {
            return Ok(AssetVerificationOutcome::invalid(
                None, None, None, None, reason,
            ));
        }
    };

    let mut box_counter = 0usize;
    let top_boxes = match parse_raw_boxes(&extracted.jumbf_bytes, &mut box_counter) {
        Ok(b) => b,
        Err(reason) => {
            return Ok(AssetVerificationOutcome::invalid(
                None, None, None, None, reason,
            ));
        }
    };
    let Some(store_box) = top_boxes.first().filter(|b| &b.tbox == b"jumb") else {
        return Ok(AssetVerificationOutcome::invalid(
            None,
            None,
            None,
            None,
            "JUMBF payload missing top-level superbox".into(),
        ));
    };
    let store_sb = match parse_superbox(store_box.body, 0, &mut box_counter) {
        Ok(sb) => sb,
        Err(reason) => {
            return Ok(AssetVerificationOutcome::invalid(
                None, None, None, None, reason,
            ));
        }
    };
    if store_sb.desc.type_uuid != UUID_C2PA_STORE {
        return Ok(AssetVerificationOutcome::invalid(
            None,
            None,
            None,
            None,
            "JUMBF top-level superbox is not a C2PA manifest store".into(),
        ));
    }

    // Active manifest is the last c2ma superbox in the store.
    let mut active_manifest: Option<JumbfSuperbox<'_>> = None;
    for child in &store_sb.children {
        if &child.tbox == b"jumb" {
            if let Ok(sb) = parse_superbox(child.body, 1, &mut box_counter) {
                if sb.desc.type_uuid == UUID_C2PA_MANIFEST {
                    active_manifest = Some(sb);
                }
            }
        }
    }
    let Some(manifest_sb) = active_manifest else {
        return Ok(AssetVerificationOutcome::invalid(
            None,
            None,
            None,
            None,
            "no active C2PA manifest found in JUMBF store".into(),
        ));
    };
    let manifest_label = manifest_sb.desc.label.clone();

    // Locate assertion store, claim, and signature superboxes inside active manifest.
    let mut assertions_sb: Option<JumbfSuperbox<'_>> = None;
    let mut claim_sb: Option<JumbfSuperbox<'_>> = None;
    let mut sig_sb: Option<JumbfSuperbox<'_>> = None;

    for child in &manifest_sb.children {
        if &child.tbox != b"jumb" {
            continue;
        }
        let sb = match parse_superbox(child.body, 2, &mut box_counter) {
            Ok(sb) => sb,
            Err(reason) => {
                return Ok(AssetVerificationOutcome::invalid(
                    manifest_label,
                    None,
                    None,
                    None,
                    reason,
                ));
            }
        };
        if sb.desc.type_uuid == UUID_C2PA_ASSERTIONS
            || sb.desc.label.as_deref() == Some("c2pa.assertions")
        {
            assertions_sb = Some(sb);
        } else if sb.desc.type_uuid == UUID_C2PA_CLAIM
            || sb.desc.type_uuid == UUID_C2PA_CLAIM_V2
            || matches!(
                sb.desc.label.as_deref(),
                Some("c2pa.claim") | Some("c2pa.claim.v2")
            )
        {
            claim_sb = Some(sb);
        } else if sb.desc.type_uuid == UUID_C2PA_SIGNATURE
            || sb.desc.label.as_deref() == Some("c2pa.signature")
        {
            sig_sb = Some(sb);
        }
    }

    let (Some(assertions_sb), Some(claim_sb), Some(sig_sb)) = (assertions_sb, claim_sb, sig_sb)
    else {
        return Ok(AssetVerificationOutcome::invalid(
            manifest_label,
            None,
            None,
            None,
            "active C2PA manifest missing required assertions, claim, or signature superbox".into(),
        ));
    };

    let is_claim_v2 = claim_sb.desc.label.as_deref() == Some("c2pa.claim.v2")
        || claim_sb.desc.type_uuid == UUID_C2PA_CLAIM_V2;
    let Some(claim_cbor_box) = claim_sb.children.iter().find(|b| &b.tbox == b"cbor") else {
        return Ok(AssetVerificationOutcome::invalid(
            manifest_label,
            None,
            None,
            None,
            "C2PA claim superbox missing cbor content box".into(),
        ));
    };
    let claim_cbor_raw = claim_cbor_box.body;

    let Some(sig_cbor_box) = sig_sb
        .children
        .iter()
        .find(|b| &b.tbox == b"cbor" || &b.tbox == b"c2cs")
    else {
        return Ok(AssetVerificationOutcome::invalid(
            manifest_label,
            None,
            None,
            None,
            "C2PA signature superbox missing COSE content box".into(),
        ));
    };
    let sig_cbor_raw = sig_cbor_box.body;

    // 1. Parse COSE_Sign1 and verify cryptographic signature + X.509 trust chain over claim_cbor_raw.
    let parsed_cose = match parse_cose_sign1_asset(sig_cbor_raw) {
        Ok(c) => c,
        Err(err) => {
            return Ok(AssetVerificationOutcome::invalid(
                manifest_label,
                None,
                None,
                None,
                format!("failed to parse COSE_Sign1 signature: {err}"),
            ));
        }
    };
    let sig_alg = alg_name(parsed_cose.alg).map(|s| s.to_string());
    let cose_outcome =
        match verify_cose_and_x509(&parsed_cose, claim_cbor_raw, &anchors, evaluation_time_unix) {
            Ok(o) => o,
            Err(err) => {
                return Ok(AssetVerificationOutcome::invalid(
                    manifest_label,
                    None,
                    None,
                    sig_alg,
                    format!("COSE/X.509 validation error: {err}"),
                ));
            }
        };

    if !cose_outcome.signature_verified {
        if matches!(
            cose_outcome.status.as_str(),
            "TRUST_ROOT_REJECTED" | "CERTIFICATE_INVALID"
        ) {
            return Ok(AssetVerificationOutcome::untrusted(
                manifest_label,
                cose_outcome.signer_subject,
                cose_outcome.signer_issuer,
                sig_alg,
                cose_outcome.findings,
            ));
        }
        return Ok(AssetVerificationOutcome::invalid(
            manifest_label,
            cose_outcome.signer_subject,
            cose_outcome.signer_issuer,
            sig_alg,
            cose_outcome
                .findings
                .into_iter()
                .next()
                .unwrap_or_else(|| "COSE_Sign1 signature verification failed".into()),
        ));
    }

    // 2. Decode claim CBOR and verify all referenced assertion hashes.
    let claim_val = match decode_cbor_asset(claim_cbor_raw, false) {
        Ok(v) => v,
        Err(err) => {
            return Ok(AssetVerificationOutcome::invalid(
                manifest_label,
                cose_outcome.signer_subject,
                cose_outcome.signer_issuer,
                sig_alg,
                format!("failed to decode C2PA claim CBOR: {err}"),
            ));
        }
    };
    let Some(claim_map) = claim_val.as_map() else {
        return Ok(AssetVerificationOutcome::invalid(
            manifest_label,
            cose_outcome.signer_subject,
            cose_outcome.signer_issuer,
            sig_alg,
            "C2PA claim CBOR is not a map".into(),
        ));
    };

    let claim_alg = map_get(claim_map, "alg")
        .and_then(CborValue::as_text)
        .unwrap_or("sha256");

    // Index assertion boxes by label
    let mut assertion_map: std::collections::BTreeMap<String, (&[u8], Option<&[u8]>)> =
        std::collections::BTreeMap::new();
    for child in &assertions_sb.children {
        if &child.tbox != b"jumb" {
            continue;
        }
        let sb = match parse_superbox(child.body, 3, &mut box_counter) {
            Ok(sb) => sb,
            Err(reason) => {
                return Ok(AssetVerificationOutcome::invalid(
                    manifest_label,
                    cose_outcome.signer_subject,
                    cose_outcome.signer_issuer,
                    sig_alg,
                    reason,
                ));
            }
        };
        if let Some(lbl) = sb.desc.label {
            let content_payload = sb
                .children
                .iter()
                .find(|b| &b.tbox == b"cbor" || &b.tbox == b"json")
                .map(|b| b.body);
            assertion_map.insert(lbl, (sb.raw_body, content_payload));
        }
    }

    let mut assertion_refs: Vec<&CborValue> = Vec::new();
    for field in ["created_assertions", "gathered_assertions", "assertions"] {
        if let Some(arr) = map_get(claim_map, field).and_then(CborValue::as_array) {
            assertion_refs.extend(arr.iter());
        }
    }
    if assertion_refs.is_empty() {
        return Ok(AssetVerificationOutcome::invalid(
            manifest_label,
            cose_outcome.signer_subject,
            cose_outcome.signer_issuer,
            sig_alg,
            "C2PA claim references zero assertions".into(),
        ));
    }

    let mut verified_hash_data_cbor: Option<&[u8]> = None;
    for aref in assertion_refs {
        let Some(amap) = aref.as_map() else {
            return Ok(AssetVerificationOutcome::invalid(
                manifest_label,
                cose_outcome.signer_subject,
                cose_outcome.signer_issuer,
                sig_alg,
                "C2PA claim assertion reference is not a map".into(),
            ));
        };
        let Some(url) = map_get(amap, "url").and_then(CborValue::as_text) else {
            return Ok(AssetVerificationOutcome::invalid(
                manifest_label,
                cose_outcome.signer_subject,
                cose_outcome.signer_issuer,
                sig_alg,
                "C2PA claim assertion reference missing url".into(),
            ));
        };
        let Some(expected_hash) = map_get(amap, "hash").and_then(CborValue::as_bytes) else {
            return Ok(AssetVerificationOutcome::invalid(
                manifest_label,
                cose_outcome.signer_subject,
                cose_outcome.signer_issuer,
                sig_alg,
                format!("C2PA claim assertion reference {url} missing hash"),
            ));
        };
        let alg = map_get(amap, "alg")
            .and_then(CborValue::as_text)
            .unwrap_or(claim_alg);
        let Some(label) = assertion_label_from_uri(url) else {
            return Ok(AssetVerificationOutcome::invalid(
                manifest_label,
                cose_outcome.signer_subject,
                cose_outcome.signer_issuer,
                sig_alg,
                format!("unsupported C2PA assertion URI {url}"),
            ));
        };
        let Some(&(superbox_body, content_payload)) = assertion_map.get(label) else {
            return Ok(AssetVerificationOutcome::invalid(
                manifest_label,
                cose_outcome.signer_subject,
                cose_outcome.signer_issuer,
                sig_alg,
                format!("referenced C2PA assertion {label} missing from assertion store"),
            ));
        };

        let digest_body = match compute_hash(alg, &[superbox_body]) {
            Ok(d) => d,
            Err(reason) => {
                return Ok(AssetVerificationOutcome::invalid(
                    manifest_label,
                    cose_outcome.signer_subject,
                    cose_outcome.signer_issuer,
                    sig_alg,
                    reason,
                ));
            }
        };
        let mut matched = ct_eq(&digest_body, expected_hash);
        if !matched && !is_claim_v2 {
            // C2PA 1.x hashes the assertion content payload for CBOR/JSON assertions.
            if let Some(payload) = content_payload {
                if let Ok(digest_payload) = compute_hash(alg, &[payload]) {
                    matched = ct_eq(&digest_payload, expected_hash);
                }
            }
        }
        if !matched {
            return Ok(AssetVerificationOutcome::invalid(
                manifest_label,
                cose_outcome.signer_subject,
                cose_outcome.signer_issuer,
                sig_alg,
                format!("C2PA assertion hash mismatch for {label}"),
            ));
        }

        if label == "c2pa.hash.data" || label.starts_with("c2pa.hash.data__") {
            verified_hash_data_cbor = content_payload;
        }
    }

    // 3. Verify hard-binding (c2pa.hash.data) over asset bytes excluding JUMBF container.
    let Some(hash_data_cbor) = verified_hash_data_cbor else {
        return Ok(AssetVerificationOutcome::invalid(
            manifest_label,
            cose_outcome.signer_subject,
            cose_outcome.signer_issuer,
            sig_alg,
            "active C2PA manifest missing hard-binding c2pa.hash.data assertion".into(),
        ));
    };
    if let Err(reason) = verify_hard_binding_hash_data(
        asset_bytes,
        &extracted.container_ranges,
        hash_data_cbor,
        claim_alg,
    ) {
        return Ok(AssetVerificationOutcome::invalid(
            manifest_label,
            cose_outcome.signer_subject,
            cose_outcome.signer_issuer,
            sig_alg,
            reason,
        ));
    }

    let claim_cbor_sha256 = Some(hex::encode(Sha256::digest(claim_cbor_raw)));
    let claim_canonical_sha256 = match compute_jumbf_claim_canonical_digest(claim_cbor_raw) {
        Ok(digest) => digest,
        Err(err) => {
            return Ok(AssetVerificationOutcome::invalid(
                manifest_label,
                cose_outcome.signer_subject,
                cose_outcome.signer_issuer,
                sig_alg,
                format!("failed to compute canonical JUMBF claim digest: {err}"),
            ));
        }
    };

    let mut findings = cose_outcome.findings;
    findings.push(
        "standard C2PA COSE_Sign1, X.509 trust chain, and JUMBF manifest verified offline".into(),
    );
    Ok(AssetVerificationOutcome {
        status: "C2PA_STANDARD_VALID".into(),
        c2pa_standard_validation: "VALID".into(),
        provenance_verification: "VERIFIED".into(),
        manifest_label,
        signer_subject: cose_outcome.signer_subject,
        issuer: cose_outcome.signer_issuer,
        signature_algorithm: sig_alg,
        claim_canonical_sha256: Some(claim_canonical_sha256),
        claim_cbor_sha256,
        trust_chain_valid: true,
        findings,
    })
}

pub(crate) fn cbor_value_to_json(val: &CborValue) -> Result<serde_json::Value, VerifyError> {
    match val {
        CborValue::Unsigned(u) => Ok(serde_json::Value::Number((*u).into())),
        CborValue::Negative(n) => Ok(serde_json::Value::Number((*n).into())),
        CborValue::Bytes(b) => Ok(serde_json::Value::String(hex::encode(b))),
        CborValue::Text(s) => Ok(serde_json::Value::String(s.clone())),
        CborValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(cbor_value_to_json(item)?);
            }
            Ok(serde_json::Value::Array(out))
        }
        CborValue::Map(entries) => {
            let mut map = serde_json::Map::with_capacity(entries.len());
            for (k, v) in entries {
                let key = match k {
                    CborValue::Text(s) => s.clone(),
                    CborValue::Unsigned(u) => u.to_string(),
                    CborValue::Negative(n) => n.to_string(),
                    _ => {
                        return Err(VerifyError::InvalidInput(
                            "C2PA claim CBOR map contains unsupported key type".into(),
                        ));
                    }
                };
                if map.insert(key, cbor_value_to_json(v)?).is_some() {
                    return Err(VerifyError::InvalidInput(
                        "C2PA claim CBOR map contains duplicate key".into(),
                    ));
                }
            }
            Ok(serde_json::Value::Object(map))
        }
        CborValue::Tag(_, inner) => cbor_value_to_json(inner),
        CborValue::Null => Ok(serde_json::Value::Null),
        CborValue::Bool(b) => Ok(serde_json::Value::Bool(*b)),
    }
}

/// Computes the canonical claim digest from raw C2PA claim CBOR bytes.
///
/// The decoded CBOR claim is projected deterministically into JSON (encoding CBOR byte
/// strings as lowercase hex), canonically CBOR-encoded via `cbor::canonical::encode_json`,
/// and hashed with SHA-256 to match `c2pa::signature::verify_with_c2pa_asset` and
/// `c2pa::signature::verify_with_sidecar_verdict`.
pub fn compute_jumbf_claim_canonical_digest(claim_cbor_raw: &[u8]) -> Result<String, VerifyError> {
    let claim_val = decode_cbor_asset(claim_cbor_raw, false)?;
    let claim_json = cbor_value_to_json(&claim_val)?;
    let canonical = encode_json(&claim_json)?;
    Ok(hex::encode(Sha256::digest(&canonical)))
}

/// Extracts and decodes the active C2PA claim from a media asset into a canonical JSON value.
pub fn extract_jumbf_claim_json(
    asset_bytes: &[u8],
    mime_type: &str,
) -> Result<serde_json::Value, VerifyError> {
    let extracted =
        extract_jumbf_from_asset(asset_bytes, mime_type).map_err(VerifyError::InvalidInput)?;
    let mut box_counter = 0usize;
    let top_boxes = parse_raw_boxes(&extracted.jumbf_bytes, &mut box_counter)
        .map_err(VerifyError::InvalidInput)?;
    let store_box = top_boxes
        .first()
        .filter(|b| &b.tbox == b"jumb")
        .ok_or_else(|| {
            VerifyError::InvalidInput("JUMBF payload missing top-level superbox".into())
        })?;
    let store_sb =
        parse_superbox(store_box.body, 0, &mut box_counter).map_err(VerifyError::InvalidInput)?;
    if store_sb.desc.type_uuid != UUID_C2PA_STORE {
        return Err(VerifyError::InvalidInput(
            "JUMBF top-level superbox is not a C2PA manifest store".into(),
        ));
    }

    let mut active_manifest: Option<JumbfSuperbox<'_>> = None;
    for child in &store_sb.children {
        if &child.tbox == b"jumb" {
            if let Ok(sb) = parse_superbox(child.body, 1, &mut box_counter) {
                if sb.desc.type_uuid == UUID_C2PA_MANIFEST {
                    active_manifest = Some(sb);
                }
            }
        }
    }
    let manifest_sb = active_manifest.ok_or_else(|| {
        VerifyError::InvalidInput("no active C2PA manifest found in JUMBF store".into())
    })?;

    for child in &manifest_sb.children {
        if &child.tbox != b"jumb" {
            continue;
        }
        let sb =
            parse_superbox(child.body, 2, &mut box_counter).map_err(VerifyError::InvalidInput)?;
        if sb.desc.type_uuid == UUID_C2PA_CLAIM
            || sb.desc.type_uuid == UUID_C2PA_CLAIM_V2
            || matches!(
                sb.desc.label.as_deref(),
                Some("c2pa.claim") | Some("c2pa.claim.v2")
            )
        {
            let claim_cbor_box =
                sb.children
                    .iter()
                    .find(|b| &b.tbox == b"cbor")
                    .ok_or_else(|| {
                        VerifyError::InvalidInput(
                            "C2PA claim superbox missing cbor content box".into(),
                        )
                    })?;
            let claim_val = decode_cbor_asset(claim_cbor_box.body, false)?;
            return cbor_value_to_json(&claim_val);
        }
    }
    Err(VerifyError::InvalidInput(
        "active C2PA manifest missing claim superbox".into(),
    ))
}

fn encode_box(tbox: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let total = (8 + body.len()) as u32;
    let mut out = Vec::with_capacity(total as usize);
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(tbox);
    out.extend_from_slice(body);
    out
}

fn encode_jumd(type_uuid: &[u8; 16], label: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(17 + label.len() + 1);
    body.extend_from_slice(type_uuid);
    body.push(0x03); // requestable + label
    body.extend_from_slice(label.as_bytes());
    body.push(0x00);
    encode_box(b"jumd", &body)
}

fn encode_superbox(type_uuid: &[u8; 16], label: &str, children: &[Vec<u8>]) -> Vec<u8> {
    let mut body = encode_jumd(type_uuid, label);
    for c in children {
        body.extend_from_slice(c);
    }
    encode_box(b"jumb", &body)
}

/// Pure-Rust helper to construct a C2PA 2.x signed JPEG asset for offline test fixtures.
///
/// Embeds a standard JUMBF manifest store in a JPEG APP11 (`FF EB`) `JP` segment,
/// binds the non-manifest JPEG bytes with `c2pa.hash.data`, hashes assertions into
/// `c2pa.claim.v2`, and signs RFC 9052 `Sig_structure` using `sign_fn`.
pub fn build_c2pa_signed_jpeg<F>(
    source_jpeg: &[u8],
    manifest_label: &str,
    title: &str,
    cose_alg: i64,
    x5chain_der: &[Vec<u8>],
    sign_fn: F,
) -> Result<Vec<u8>, VerifyError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, VerifyError>,
{
    build_c2pa_signed_jpeg_with_claim(
        source_jpeg,
        manifest_label,
        title,
        cose_alg,
        x5chain_der,
        sign_fn,
    )
    .map(|(jpeg, _)| jpeg)
}

/// Constrói um JPEG assinado C2PA 2.x para fixtures offline e retorna também a
/// representação JSON canônica do claim JUMBF embutido.
pub fn build_c2pa_signed_jpeg_with_claim<F>(
    source_jpeg: &[u8],
    manifest_label: &str,
    title: &str,
    cose_alg: i64,
    x5chain_der: &[Vec<u8>],
    sign_fn: F,
) -> Result<(Vec<u8>, serde_json::Value), VerifyError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, VerifyError>,
{
    if source_jpeg.len() < 4 || source_jpeg[0] != 0xFF || source_jpeg[1] != 0xD8 {
        return Err(VerifyError::InvalidInput(
            "source_jpeg must start with JPEG SOI marker".into(),
        ));
    }

    // Insert APP11 right after SOI (offset 2).
    let insert_offset = 2usize;
    let asset_hash = Sha256::digest(source_jpeg).to_vec();

    // Build c2pa.actions.v2 assertion
    let actions_cbor = encode_cbor(&CborValue::Map(vec![(
        CborValue::Text("actions".into()),
        CborValue::Array(vec![CborValue::Map(vec![
            (
                CborValue::Text("action".into()),
                CborValue::Text("c2pa.created".into()),
            ),
            (
                CborValue::Text("digitalSourceType".into()),
                CborValue::Text(
                    "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCreation".into(),
                ),
            ),
        ])]),
    )]));
    let actions_superbox = encode_superbox(
        &UUID_CBOR,
        "c2pa.actions.v2",
        &[encode_box(b"cbor", &actions_cbor)],
    );
    let actions_hash = Sha256::digest(&actions_superbox[8..]).to_vec();

    // Two-pass sizing so c2pa.hash.data exclusion length matches exact APP11 segment length.
    let mut exclusion_len: u64 = 0;
    let mut final_app11 = Vec::new();

    // Signer is FnOnce, so first compute deterministic signature length via dry-run placeholder?
    // Even simpler: compute exact exclusion length after building with fixed-width 4-byte CBOR uint
    // OR compute exact signature size from algorithm, or build once with known sig len!
    // Wait: we can compute the exact claim CBOR once exclusion_len converges, and only invoke sign_fn
    // on the final pass!
    let dummy_sig_len = match cose_alg {
        crate::c2pa::cose::COSE_ALG_ES256 | crate::c2pa::cose::COSE_ALG_EDDSA => 64usize,
        crate::c2pa::cose::COSE_ALG_ES384 => 96usize,
        crate::c2pa::cose::COSE_ALG_PS256 => 256usize,
        _ => 64usize,
    };

    let build_jumbf = |ex_len: u64, sig_bytes: &[u8]| -> (Vec<u8>, Vec<u8>) {
        let hash_data_cbor = encode_cbor(&CborValue::Map(vec![
            (
                CborValue::Text("exclusions".into()),
                CborValue::Array(vec![CborValue::Map(vec![
                    (
                        CborValue::Text("start".into()),
                        CborValue::Unsigned(insert_offset as u64),
                    ),
                    (
                        CborValue::Text("length".into()),
                        CborValue::Unsigned(ex_len),
                    ),
                ])]),
            ),
            (
                CborValue::Text("name".into()),
                CborValue::Text("jumbf manifest".into()),
            ),
            (
                CborValue::Text("alg".into()),
                CborValue::Text("sha256".into()),
            ),
            (
                CborValue::Text("hash".into()),
                CborValue::Bytes(asset_hash.clone()),
            ),
        ]));
        let hash_data_superbox = encode_superbox(
            &UUID_CBOR,
            "c2pa.hash.data",
            &[encode_box(b"cbor", &hash_data_cbor)],
        );
        let hash_data_hash = Sha256::digest(&hash_data_superbox[8..]).to_vec();

        let assertions_superbox = encode_superbox(
            &UUID_C2PA_ASSERTIONS,
            "c2pa.assertions",
            &[actions_superbox.clone(), hash_data_superbox],
        );

        let claim_cbor = encode_cbor(&CborValue::Map(vec![
            (
                CborValue::Text("instanceID".into()),
                CborValue::Text(format!("xmp:iid:{manifest_label}")),
            ),
            (
                CborValue::Text("claim_generator_info".into()),
                CborValue::Array(vec![CborValue::Map(vec![
                    (
                        CborValue::Text("name".into()),
                        CborValue::Text("Arkhe".into()),
                    ),
                    (
                        CborValue::Text("version".into()),
                        CborValue::Text("1.0".into()),
                    ),
                ])]),
            ),
            (
                CborValue::Text("signature".into()),
                CborValue::Text("self#jumbf=c2pa.signature".into()),
            ),
            (
                CborValue::Text("created_assertions".into()),
                CborValue::Array(vec![
                    CborValue::Map(vec![
                        (
                            CborValue::Text("url".into()),
                            CborValue::Text("self#jumbf=c2pa.assertions/c2pa.hash.data".into()),
                        ),
                        (
                            CborValue::Text("hash".into()),
                            CborValue::Bytes(hash_data_hash),
                        ),
                    ]),
                    CborValue::Map(vec![
                        (
                            CborValue::Text("url".into()),
                            CborValue::Text("self#jumbf=c2pa.assertions/c2pa.actions.v2".into()),
                        ),
                        (
                            CborValue::Text("hash".into()),
                            CborValue::Bytes(actions_hash.clone()),
                        ),
                    ]),
                ]),
            ),
            (
                CborValue::Text("dc:title".into()),
                CborValue::Text(title.into()),
            ),
            (
                CborValue::Text("alg".into()),
                CborValue::Text("sha256".into()),
            ),
        ]));
        let claim_superbox = encode_superbox(
            &UUID_C2PA_CLAIM,
            "c2pa.claim.v2",
            &[encode_box(b"cbor", &claim_cbor)],
        );

        let cose_bytes = encode_cose_sign1(cose_alg, x5chain_der, sig_bytes);
        let sig_superbox = encode_superbox(
            &UUID_C2PA_SIGNATURE,
            "c2pa.signature",
            &[encode_box(b"cbor", &cose_bytes)],
        );

        let manifest_superbox = encode_superbox(
            &UUID_C2PA_MANIFEST,
            manifest_label,
            &[assertions_superbox, claim_superbox, sig_superbox],
        );
        let store_superbox = encode_superbox(&UUID_C2PA_STORE, "c2pa", &[manifest_superbox]);
        (store_superbox, claim_cbor)
    };

    // Converge APP11 segment length (12 bytes overhead: FF EB + 2B len + 2B "JP" + 2B En + 4B Z)
    let dummy_sig = vec![0u8; dummy_sig_len];
    for _ in 0..4 {
        let (store, _) = build_jumbf(exclusion_len, &dummy_sig);
        let next_len = (12 + store.len()) as u64;
        if next_len == exclusion_len {
            break;
        }
        exclusion_len = next_len;
    }

    let (_, claim_cbor) = build_jumbf(exclusion_len, &dummy_sig);
    let protected_raw = encode_cose_protected_header(cose_alg, x5chain_der);
    let sig_structure = cose_sig_structure(&protected_raw, &claim_cbor);
    let real_sig = sign_fn(&sig_structure)?;
    if real_sig.len() != dummy_sig_len {
        return Err(VerifyError::InvalidInput(format!(
            "unexpected COSE signature length: got {}, expected {}",
            real_sig.len(),
            dummy_sig_len
        )));
    }
    let (store, _) = build_jumbf(exclusion_len, &real_sig);

    let app11_payload_len = 2 + 2 + 4 + store.len(); // CI + En + Z + JUMBF
    let seg_len = u16::try_from(2 + app11_payload_len).map_err(|_| {
        VerifyError::InvalidInput("JUMBF manifest exceeds single JPEG APP11 segment".into())
    })?;
    final_app11.extend_from_slice(&[0xFF, 0xEB]);
    final_app11.extend_from_slice(&seg_len.to_be_bytes());
    final_app11.extend_from_slice(b"JP");
    final_app11.extend_from_slice(&1u16.to_be_bytes()); // En = 1
    final_app11.extend_from_slice(&1u32.to_be_bytes()); // Z = 1
    final_app11.extend_from_slice(&store);
    debug_assert_eq!(final_app11.len() as u64, exclusion_len);

    let mut out = Vec::with_capacity(source_jpeg.len() + final_app11.len());
    out.extend_from_slice(&source_jpeg[..insert_offset]);
    out.extend_from_slice(&final_app11);
    out.extend_from_slice(&source_jpeg[insert_offset..]);
    let claim_val = decode_cbor_asset(&claim_cbor, false)?;
    let claim_json = cbor_value_to_json(&claim_val)?;
    Ok((out, claim_json))
}

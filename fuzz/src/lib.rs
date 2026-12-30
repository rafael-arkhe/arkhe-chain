//! Harness compartilhado de fuzzing OSEE (`arkhe-chain-fuzz`).
//!
//! Exercita de forma determinística (em `cargo test` / smoke-run) e via `libFuzzer`
//! (`--features libfuzzer`) duas fronteiras críticas de entrada não confiável:
//! 1. Parsers binários e desserialização P2P (`arkhe-core`, `arkhe-p2p-core`,
//!    `arkhe-afir`, `arkhe-p2p`, `arkhe-safety-protocol`);
//! 2. Fronteira FFI/SHM (`arkhe-kernel::rt_frame_shm::RtFrameShm` e
//!    `arkhe-verify-core::mmr` exposto pela extensão PyO3 `arkhe-native`).

#![deny(unsafe_code)]

use arkhe_afir::AfirReceipt;
use arkhe_core::canonical::{decode_canonical, Cbor};
use arkhe_core::rfc0002::AttestationRecord;
use arkhe_kernel::rt_frame_shm::{
    decode_shm_header_bytes, RtFrameKind, RtFrameRecord, RtFrameShm, RT_FRAME_PAYLOAD_BYTES,
    RT_FRAME_SHM_HEADER_BYTES, RT_FRAME_SHM_MAGIC, RT_FRAME_SHM_SLOT_COUNT, RT_FRAME_SHM_VERSION,
};
use arkhe_p2p::hashtree::HashtreeCid;
use arkhe_p2p_core::from_canonical_cbor;
use arkhe_safety_protocol::{decode_json_line, CanonicalSafetyReceipt};
use arkhe_verify_core::mmr::{
    verify_inclusion_proof_bytes_checked, InclusionProof, AKG_MMR_V2_PROFILE_ID,
};
use std::path::Path;

/// Exercita parsers binários e desserializadores P2P com bytes arbitrários.
///
/// Nenhuma entrada malformada deve causar panic, overflow ou erro não tratado.
pub fn fuzz_p2p_binary_parsers(data: &[u8]) {
    // 1. AKG-CBOR-v1 (RFC 8949 determinístico).
    if let Ok(decoded) = decode_canonical(data) {
        let reencoded = decoded.encode();
        let _ = decode_canonical(&reencoded);
    }

    // 2. Envelope binário RFC-0002 em CBOR canônico.
    let _ = AttestationRecord::from_canonical_cbor(data);

    // 3. Recibo P2P AFiR v2 via CBOR canônico.
    let _ = from_canonical_cbor::<AfirReceipt>(data);

    // 4. Fronteira de texto/bech32/TLV P2P e linha JSON IPC fail-closed.
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = HashtreeCid::from_nhash(text);
        let _ = decode_json_line::<CanonicalSafetyReceipt>(text);
    }
}

/// Exercita a fronteira binária SHM/FFI (`RtFrameShm` e prova MMR consumida por `arkhe-native`).
pub fn fuzz_ffi_rt_frame_shm(data: &[u8]) {
    // 1. Parser de cabeçalho binário SHM de 64 bytes com magic ARKHRT01 + CRC32C.
    let _ = decode_shm_header_bytes(data);

    // 2. Enfileiramento e drenagem lock-free no ring-buffer RtFrameShm (160 bytes/payload).
    if let Some((&kind_byte, rest)) = data.split_first() {
        let kind = RtFrameKind::from_u8(kind_byte).unwrap_or(RtFrameKind::ControlCycleFrame);
        let mut payload = [0u8; RT_FRAME_PAYLOAD_BYTES];
        let copy_len = rest.len().min(RT_FRAME_PAYLOAD_BYTES);
        payload[..copy_len].copy_from_slice(&rest[..copy_len]);

        let shm = RtFrameShm::new_in_memory();
        if let Ok(ticket) = shm.enqueue_lock_free(kind, &payload) {
            let mut drained: Vec<RtFrameRecord> = Vec::with_capacity(1);
            let consumed = shm
                .try_drain_ready_into(&mut drained, 1)
                .expect("quadro recém-enfileirado deve drenar sem corrupção");
            assert_eq!(consumed, 1);
            assert_eq!(drained.len(), 1);
            assert_eq!(drained[0].ticket, ticket);
            assert_eq!(drained[0].kind, kind);
            assert_eq!(drained[0].payload, payload);
        }
    }

    // 3. Verificação de prova de inclusão MMR (fronteira exposta via PyO3 em arkhe-native).
    if data.len() >= 48 {
        let leaf_index = u64::from_le_bytes(data[0..8].try_into().unwrap());
        let total_leaves = u64::from_le_bytes(data[8..16].try_into().unwrap());
        let expected_root: [u8; 32] = data[16..48].try_into().unwrap();
        let tail = &data[48..];
        let mut hashes = Vec::new();
        let mut directions = Vec::new();
        for chunk in tail.chunks_exact(33).take(8) {
            let mut h = [0u8; 32];
            h.copy_from_slice(&chunk[0..32]);
            hashes.push(h);
            directions.push(if chunk[32] & 1 == 0 {
                "left".to_string()
            } else {
                "right".to_string()
            });
        }
        let proof = InclusionProof {
            profile: AKG_MMR_V2_PROFILE_ID.to_string(),
            leaf_index,
            total_leaves,
            hashes,
            directions,
        };
        let _ = verify_inclusion_proof_bytes_checked(tail, &proof, &expected_root);
    }
}

/// Sementes determinísticas de corpus para `p2p_binary_parsers`.
pub fn p2p_corpus_seeds() -> Vec<Vec<u8>> {
    let valid_cbor = Cbor::Map(vec![
        ("kind".into(), Cbor::Text("p2p-seed".into())),
        ("seq".into(), Cbor::Uint(42)),
        ("payload".into(), Cbor::Bytes(vec![0xDE, 0xAD, 0xBE, 0xEF])),
    ])
    .encode();

    vec![
        Vec::new(),
        vec![0x00],
        vec![0xFF; 64],
        valid_cbor,
        b"hashtree:nhash1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq".to_vec(),
        br#"{"version":1,"sequence":0,"prev_hash":"0000"}"#.to_vec(),
        vec![0xBF, 0xFF], // CBOR indefinite-length map (não canônico, deve ser rejeitado)
    ]
}

/// Sementes determinísticas de corpus para `ffi_rt_frame_shm`.
pub fn ffi_rt_frame_shm_corpus_seeds() -> Vec<Vec<u8>> {
    let mut header_like = vec![0u8; RT_FRAME_SHM_HEADER_BYTES];
    header_like[0..8].copy_from_slice(RT_FRAME_SHM_MAGIC);
    header_like[8..12].copy_from_slice(&RT_FRAME_SHM_VERSION.to_le_bytes());
    header_like[12..16].copy_from_slice(&(RT_FRAME_SHM_SLOT_COUNT as u32).to_le_bytes());

    let mut full_frame = vec![RtFrameKind::NonceReserveSync as u8];
    full_frame.extend((0u8..RT_FRAME_PAYLOAD_BYTES as u8).map(|i| i.wrapping_mul(7)));

    vec![
        Vec::new(),
        vec![0x00; 16],
        header_like,
        full_frame,
        vec![0xFF; RT_FRAME_PAYLOAD_BYTES + 64],
    ]
}

struct XorShift64(u64);

impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

fn mutate_seed(seed: &[u8], rng: &mut XorShift64) -> Vec<u8> {
    let mut out = seed.to_vec();
    match rng.next() % 4 {
        0 if !out.is_empty() => {
            let idx = (rng.next() as usize) % out.len();
            let bit = 1u8 << (rng.next() % 8);
            out[idx] ^= bit;
        }
        1 if !out.is_empty() => {
            let new_len = (rng.next() as usize) % out.len();
            out.truncate(new_len);
        }
        2 => {
            let extra = ((rng.next() as usize) % 32) + 1;
            for _ in 0..extra {
                out.push((rng.next() & 0xFF) as u8);
            }
        }
        _ => {
            if !out.is_empty() {
                let idx = (rng.next() as usize) % out.len();
                out[idx] = (rng.next() & 0xFF) as u8;
            } else {
                out.push((rng.next() & 0xFF) as u8);
            }
        }
    }
    out
}

/// Executa um smoke-run determinístico sobre todas as sementes, mutações e arquivos opcionais em `FUZZ_CORPUS_DIR`.
pub fn run_smoke_suite(target_name: &str, entry: fn(&[u8]), seeds: &[Vec<u8>]) -> usize {
    let mut executed = 0usize;
    let mut rng = XorShift64(0x4152_4B48_455F_5345 ^ (target_name.len() as u64));

    for seed in seeds {
        entry(seed);
        executed += 1;
        for _ in 0..16 {
            let mutated = mutate_seed(seed, &mut rng);
            entry(&mutated);
            executed += 1;
        }
    }

    if let Ok(corpus_dir) = std::env::var("FUZZ_CORPUS_DIR") {
        let dir_path = Path::new(&corpus_dir);
        if let Ok(entries) = std::fs::read_dir(dir_path) {
            for item in entries.flatten() {
                if item.path().is_file() {
                    if let Ok(bytes) = std::fs::read(item.path()) {
                        entry(&bytes);
                        executed += 1;
                    }
                }
            }
        }
    }

    executed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smoke_p2p_binary_parsers_never_panics() {
        let seeds = p2p_corpus_seeds();
        assert!(
            !seeds.is_empty(),
            "corpus de sementes P2P não pode ser vazio"
        );
        let executed = run_smoke_suite("p2p_binary_parsers", fuzz_p2p_binary_parsers, &seeds);
        assert!(executed >= seeds.len() * 17);
    }

    #[test]
    fn smoke_ffi_rt_frame_shm_never_panics() {
        let seeds = ffi_rt_frame_shm_corpus_seeds();
        assert!(
            !seeds.is_empty(),
            "corpus de sementes RtFrameShm não pode ser vazio"
        );
        let executed = run_smoke_suite("ffi_rt_frame_shm", fuzz_ffi_rt_frame_shm, &seeds);
        assert!(executed >= seeds.len() * 17);
    }

    #[test]
    fn rt_frame_shm_header_rejects_corrupted_crc_and_truncation() {
        assert!(decode_shm_header_bytes(&[]).is_err());
        assert!(decode_shm_header_bytes(&[0u8; RT_FRAME_SHM_HEADER_BYTES]).is_err());

        let mut bad_crc = [0u8; RT_FRAME_SHM_HEADER_BYTES];
        bad_crc[0..8].copy_from_slice(RT_FRAME_SHM_MAGIC);
        bad_crc[8..12].copy_from_slice(&RT_FRAME_SHM_VERSION.to_le_bytes());
        bad_crc[12..16].copy_from_slice(&(RT_FRAME_SHM_SLOT_COUNT as u32).to_le_bytes());
        assert!(decode_shm_header_bytes(&bad_crc).is_err());
    }

    #[test]
    fn p2p_parsers_reject_malformed_inputs_fail_closed() {
        assert!(decode_canonical(&[0xBF, 0xFF]).is_err());
        assert!(AttestationRecord::from_canonical_cbor(&[0xFF; 8]).is_err());
        assert!(from_canonical_cbor::<AfirReceipt>(&[0xFF; 8]).is_err());
        assert!(HashtreeCid::from_nhash("nhash1invalid").is_err());
        assert!(decode_json_line::<CanonicalSafetyReceipt>("{malformed").is_err());
    }
}

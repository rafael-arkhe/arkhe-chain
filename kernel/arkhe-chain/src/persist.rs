use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::Path;

use crate::codec::{decode_tx, encode_tx};
use crate::error::ChainError;
use crate::ethereum::EthereumExecutionId;
use crate::state::ChainState;
use crate::tx::{account_id, Transaction, MLDSA65_PK_LEN};

const MAGIC_V5: &[u8; 8] = b"AKGCHNS5";
const MAGIC_V6: &[u8; 8] = b"AKGCHNS6";
const MAGIC_V7: &[u8; 8] = b"AKGCHNS7";
const MAGIC_V8: &[u8; 8] = b"AKGCHNS8";
const MAGIC_V9: &[u8; 8] = b"AKGCHNS9";
const MAGIC_V10: &[u8; 8] = b"AKGCHN10";
const MAGIC_V11: &[u8; 8] = b"AKGCHN11";
const MAGIC_V12: &[u8; 8] = b"AKGCHN12";
const MAX_SNAPSHOT: usize = 64 * 1024 * 1024;
const MAX_MEMPOOL: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StoredEthereumLink {
    pub(crate) execution: EthereumExecutionId,
    pub(crate) proof_digest: Option<[u8; 32]>,
}

pub(crate) struct Snapshot {
    pub(crate) height: u64,
    pub(crate) tip: [u8; 32],
    pub(crate) mmr_count: u64,
    pub(crate) peaks: Vec<[u8; 32]>,
    pub(crate) balances: BTreeMap<String, u64>,
    pub(crate) nonces: BTreeMap<String, u64>,
    pub(crate) blocks: Vec<Vec<u8>>,
    pub(crate) mempool: Vec<Transaction>,
    pub(crate) ed25519: BTreeMap<String, [u8; 32]>,
    pub(crate) mldsa: BTreeMap<String, [u8; MLDSA65_PK_LEN]>,
    pub(crate) forks: Vec<Vec<u8>>,
    pub(crate) precommits: Vec<DecodedPrecommit>,
    pub(crate) ethereum_links: BTreeMap<u64, StoredEthereumLink>,
    pub(crate) ethereum_attestations: BTreeMap<u64, [u8; 32]>,
    pub(crate) sync: Option<DecodedSync>,
    pub(crate) committed: u64,
    pub(crate) genesis: Option<[u8; 32]>,
}

pub(crate) struct DecodedSync {
    pub(crate) remote_tip: [u8; 32],
    pub(crate) cursor: [u8; 32],
    pub(crate) blocks: Vec<([u8; 32], Vec<u8>)>,
}

pub(crate) struct SyncView<'a> {
    pub(crate) remote_tip: [u8; 32],
    pub(crate) cursor: [u8; 32],
    pub(crate) blocks: &'a [([u8; 32], Vec<u8>)],
}

pub(crate) struct DecodedPrecommit {
    pub(crate) vote: crate::Precommit,
    pub(crate) preimage: u8,
}

// Internal snapshot serializer taking disjoint borrowed fields of `ArkheNode`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_snapshot(
    state: &ChainState,
    by_height: &BTreeMap<u64, [u8; 32]>,
    blocks: &HashMap<[u8; 32], Vec<u8>>,
    mempool: &VecDeque<Transaction>,
    forks: &[Vec<u8>],
    precommits: &BTreeMap<(u64, String), crate::StoredPrecommit>,
    ethereum_links: &BTreeMap<u64, StoredEthereumLink>,
    ethereum_attestations: &BTreeMap<u64, [u8; 32]>,
    sync: Option<&SyncView<'_>>,
    committed: u64,
    genesis: [u8; 32],
) -> Result<Vec<u8>, ChainError> {
    if by_height.len() as u64 != state.height {
        return Err(ChainError::Snapshot);
    }
    if state.frontier.peaks.len() != state.frontier.count.count_ones() as usize {
        return Err(ChainError::Snapshot);
    }
    let mut ordered = Vec::with_capacity(state.height as usize);
    for height in 1..=state.height {
        let hash = by_height.get(&height).ok_or(ChainError::Snapshot)?;
        let bytes = blocks.get(hash).ok_or(ChainError::Snapshot)?;
        ordered.push(bytes.clone());
    }
    if committed > state.height {
        return Err(ChainError::Snapshot);
    }
    let mut out = Vec::new();
    let has_eth_proofs = ethereum_links
        .values()
        .any(|stored| stored.proof_digest.is_some());
    let has_attestations = !ethereum_attestations.is_empty();
    if has_eth_proofs {
        out.extend_from_slice(MAGIC_V12);
        let flags = u8::from(sync.is_some())
            | (u8::from(committed > 0) << 1)
            | (u8::from(has_attestations) << 2);
        out.push(flags);
    } else if has_attestations {
        out.extend_from_slice(MAGIC_V11);
    } else {
        let magic = match (sync.is_some(), committed > 0) {
            (false, false) => MAGIC_V7,
            (true, false) => MAGIC_V8,
            (false, true) => MAGIC_V9,
            (true, true) => MAGIC_V10,
        };
        out.extend_from_slice(magic);
    }
    push_u64(&mut out, state.height);
    out.extend_from_slice(&state.tip);
    push_u64(&mut out, state.frontier.count);
    push_u32(&mut out, state.frontier.peaks.len() as u32);
    for peak in &state.frontier.peaks {
        out.extend_from_slice(peak);
    }
    write_accounts(&mut out, state.balance_map())?;
    write_accounts(&mut out, state.nonce_map())?;
    push_u32(&mut out, ordered.len() as u32);
    for block in &ordered {
        push_u32(&mut out, block.len() as u32);
        out.extend_from_slice(block);
    }
    let queued = u32::try_from(mempool.len()).map_err(|_| ChainError::Snapshot)?;
    if mempool.len() > MAX_MEMPOOL {
        return Err(ChainError::Snapshot);
    }
    push_u32(&mut out, queued);
    for tx in mempool {
        let encoded = encode_tx(tx);
        push_u32(&mut out, encoded.len() as u32);
        out.extend_from_slice(&encoded);
    }
    write_keys(&mut out, state.account_keys())?;
    write_keys(&mut out, state.account_mldsa())?;
    let fork_count = u32::try_from(forks.len()).map_err(|_| ChainError::Snapshot)?;
    if forks.len() > 1_000 {
        return Err(ChainError::Snapshot);
    }
    push_u32(&mut out, fork_count);
    for fork in forks {
        let n = u32::try_from(fork.len()).map_err(|_| ChainError::Snapshot)?;
        if fork.is_empty() || fork.len() > 2 * 1024 * 1024 {
            return Err(ChainError::Snapshot);
        }
        push_u32(&mut out, n);
        out.extend_from_slice(fork);
    }
    write_precommits(&mut out, precommits)?;
    write_ethereum_links(&mut out, ethereum_links, has_eth_proofs)?;
    if has_attestations {
        if !has_eth_proofs {
            let mut flags = 0u8;
            if sync.is_some() {
                flags |= 1;
            }
            if committed > 0 {
                flags |= 2;
            }
            out.push(flags);
        }
        write_ethereum_attestations(&mut out, ethereum_attestations, ethereum_links)?;
    }
    if let Some(sync) = sync {
        write_sync(&mut out, sync)?;
    }
    if committed > 0 {
        push_u64(&mut out, committed);
    }
    out.extend_from_slice(&genesis);
    if out.len() > MAX_SNAPSHOT {
        return Err(ChainError::Snapshot);
    }
    Ok(out)
}

pub(crate) fn decode_snapshot(bytes: &[u8]) -> Result<Snapshot, ChainError> {
    if bytes.len() > MAX_SNAPSHOT {
        return Err(ChainError::Snapshot);
    }
    let mut rd = Rd { buf: bytes, i: 0 };
    let magic = rd.take(8)?;
    let (citations, rounds, mut sync_trailer, mut commit_trailer, attestation_trailer, _eth_proofs) =
        if magic == MAGIC_V12 {
            (true, true, false, false, true, true)
        } else if magic == MAGIC_V11 {
            (true, true, false, false, true, false)
        } else if magic == MAGIC_V10 {
            (true, true, true, true, false, false)
        } else if magic == MAGIC_V9 {
            (true, true, false, true, false, false)
        } else if magic == MAGIC_V8 {
            (true, true, true, false, false, false)
        } else if magic == MAGIC_V7 {
            (true, true, false, false, false, false)
        } else if magic == MAGIC_V6 {
            (true, false, false, false, false, false)
        } else if magic == MAGIC_V5 {
            (false, false, false, false, false, false)
        } else {
            return Err(ChainError::Snapshot);
        }
        (
            true,
            true,
            (flags & 0x01) != 0,
            (flags & 0x02) != 0,
            (flags & 0x04) != 0,
            true,
            false,
        )
    } else if magic == MAGIC_V11 {
        (true, true, false, false, true, false, true)
    } else if magic == MAGIC_V10 {
        (true, true, true, true, false, false, false)
    } else if magic == MAGIC_V9 {
        (true, true, false, true, false, false, false)
    } else if magic == MAGIC_V8 {
        (true, true, true, false, false, false, false)
    } else if magic == MAGIC_V7 {
        (true, true, false, false, false, false, false)
    } else if magic == MAGIC_V6 {
        (true, false, false, false, false, false, false)
    } else if magic == MAGIC_V5 {
        (false, false, false, false, false, false, false)
    } else {
        return Err(ChainError::Snapshot);
    };
    let height = rd.u64()?;
    let tip = rd.arr32()?;
    let mmr_count = rd.u64()?;
    let peak_count = rd.u32()? as usize;
    if peak_count != mmr_count.count_ones() as usize || peak_count > 64 {
        return Err(ChainError::Snapshot);
    }
    let mut peaks = Vec::with_capacity(peak_count);
    for _ in 0..peak_count {
        peaks.push(rd.arr32()?);
    }
    let balances = read_accounts(&mut rd)?;
    let nonces = read_accounts(&mut rd)?;
    let block_count = rd.u32()? as usize;
    if block_count as u64 != height || block_count > 100_000 {
        return Err(ChainError::Snapshot);
    }
    let mut blocks = Vec::with_capacity(block_count);
    for _ in 0..block_count {
        let n = rd.u32()? as usize;
        if n == 0 || n > 2 * 1024 * 1024 {
            return Err(ChainError::Snapshot);
        }
        blocks.push(rd.take(n)?.to_vec());
    }
    let queued = rd.u32()? as usize;
    if queued > MAX_MEMPOOL {
        return Err(ChainError::Snapshot);
    }
    let mut mempool = Vec::with_capacity(queued);
    for _ in 0..queued {
        let n = rd.u32()? as usize;
        if n == 0 || n > 16 * 1024 {
            return Err(ChainError::Snapshot);
        }
        mempool.push(decode_tx(rd.take(n)?).map_err(|_| ChainError::Snapshot)?);
    }
    let ed25519 = read_keys(&mut rd)?;
    for public in ed25519.values() {
        libp2p::identity::ed25519::PublicKey::try_from_bytes(public)
            .map_err(|_| ChainError::Snapshot)?;
    }
    let mldsa = read_keys(&mut rd)?;
    for public in mldsa.values() {
        crate::tx::decode_mldsa_public(public).map_err(|_| ChainError::Snapshot)?;
    }
    let fork_count = rd.u32()? as usize;
    if fork_count > 1_000 {
        return Err(ChainError::Snapshot);
    }
    let mut forks = Vec::with_capacity(fork_count);
    for _ in 0..fork_count {
        let n = rd.u32()? as usize;
        if n == 0 || n > 2 * 1024 * 1024 {
            return Err(ChainError::Snapshot);
        }
        forks.push(rd.take(n)?.to_vec());
    }
    let precommits = read_precommits(&mut rd, rounds)?;
    let ethereum_links = if citations {
        read_ethereum_links(&mut rd, eth_proofs)?
    } else {
        BTreeMap::new()
    };
    let ethereum_attestations = if attestation_trailer {
        if v11_flags_inline {
            let flags = rd.take(1)?[0];
            if flags & !0b11 != 0 {
                return Err(ChainError::Snapshot);
            }
            sync_trailer = (flags & 1) != 0;
            commit_trailer = (flags & 2) != 0;
        }
        read_ethereum_attestations(&mut rd, &ethereum_links)?
    } else {
        BTreeMap::new()
    };
    let sync = if sync_trailer {
        Some(read_sync(&mut rd)?)
    } else {
        None
    };
    let committed = if commit_trailer {
        let committed = rd.u64()?;
        if committed == 0 || committed > height {
            return Err(ChainError::Snapshot);
        }
        committed
    } else {
        0
    };
    let genesis = if bytes.len() - rd.i == 32 {
        Some(rd.arr32()?)
    } else if rd.i != bytes.len() {
        return Err(ChainError::Snapshot);
    } else {
        None
    };
    Ok(Snapshot {
        height,
        tip,
        mmr_count,
        peaks,
        balances,
        nonces,
        blocks,
        mempool,
        ed25519,
        mldsa,
        forks,
        precommits,
        ethereum_links,
        ethereum_attestations,
        sync,
        committed,
        genesis,
    })
}

fn write_sync(out: &mut Vec<u8>, sync: &SyncView<'_>) -> Result<(), ChainError> {
    let count = sync.blocks.len();
    if count == 0 || count > 128 {
        return Err(ChainError::Snapshot);
    }
    out.extend_from_slice(&sync.remote_tip);
    out.extend_from_slice(&sync.cursor);
    push_u32(out, u32::try_from(count).map_err(|_| ChainError::Snapshot)?);
    for (hash, body) in sync.blocks {
        if body.is_empty() || body.len() > 2 * 1024 * 1024 || crate::tx::block_hash(body) != *hash {
            return Err(ChainError::Snapshot);
        }
        out.extend_from_slice(hash);
        push_u32(
            out,
            u32::try_from(body.len()).map_err(|_| ChainError::Snapshot)?,
        );
        out.extend_from_slice(body);
    }
    Ok(())
}

fn read_sync(rd: &mut Rd<'_>) -> Result<DecodedSync, ChainError> {
    let remote_tip = rd.arr32()?;
    let cursor = rd.arr32()?;
    let count = rd.u32()? as usize;
    if count == 0 || count > 128 {
        return Err(ChainError::Snapshot);
    }
    let mut blocks = Vec::with_capacity(count);
    for _ in 0..count {
        let hash = rd.arr32()?;
        let len = rd.u32()? as usize;
        if len == 0 || len > 2 * 1024 * 1024 {
            return Err(ChainError::Snapshot);
        }
        let body = rd.take(len)?.to_vec();
        if crate::tx::block_hash(&body) != hash {
            return Err(ChainError::Snapshot);
        }
        blocks.push((hash, body));
    }
    Ok(DecodedSync {
        remote_tip,
        cursor,
        blocks,
    })
}

fn write_ethereum_links(
    out: &mut Vec<u8>,
    links: &BTreeMap<u64, StoredEthereumLink>,
    with_proofs: bool,
) -> Result<(), ChainError> {
    let n = u32::try_from(links.len()).map_err(|_| ChainError::Snapshot)?;
    if links.len() > 100_000 {
        return Err(ChainError::Snapshot);
    }
    push_u32(out, n);
    let mut previous_number = 0u64;
    let mut seen_hashes = Vec::new();
    for (height, stored) in links {
        let execution = stored.execution;
        if *height == 0
            || execution.number == 0
            || execution.number <= previous_number
            || execution.hash == [0u8; 32]
            || seen_hashes.contains(&execution.hash)
        {
            return Err(ChainError::Snapshot);
        }
        previous_number = execution.number;
        seen_hashes.push(execution.hash);
        push_u64(out, *height);
        push_u64(out, execution.number);
        out.extend_from_slice(&execution.hash);
        if with_proofs {
            match stored.proof_digest {
                Some(digest) => {
                    if digest == [0u8; 32] {
                        return Err(ChainError::Snapshot);
                    }
                    out.push(1);
                    out.extend_from_slice(&digest);
                }
                None => out.push(0),
            }
        }
    }
    Ok(())
}

fn read_ethereum_links(
    rd: &mut Rd<'_>,
    with_proofs: bool,
) -> Result<BTreeMap<u64, StoredEthereumLink>, ChainError> {
    let n = rd.u32()? as usize;
    if n > 100_000 {
        return Err(ChainError::Snapshot);
    }
    let mut links = BTreeMap::new();
    let mut previous_number = 0u64;
    let mut seen_hashes = Vec::new();
    for _ in 0..n {
        let height = rd.u64()?;
        let number = rd.u64()?;
        let hash = rd.arr32()?;
        let proof_digest = if with_proofs {
            match rd.take(1)?[0] {
                0 => None,
                1 => {
                    let digest = rd.arr32()?;
                    if digest == [0u8; 32] {
                        return Err(ChainError::Snapshot);
                    }
                    Some(digest)
                }
                _ => return Err(ChainError::Snapshot),
            }
        } else {
            None
        };
        if height == 0
            || links
                .last_key_value()
                .is_some_and(|(stored, _)| height <= *stored)
            || number == 0
            || number <= previous_number
            || hash == [0u8; 32]
            || seen_hashes.contains(&hash)
        {
            return Err(ChainError::Snapshot);
        }
        previous_number = number;
        seen_hashes.push(hash);
        links.insert(
            height,
            StoredEthereumLink {
                execution: EthereumExecutionId { number, hash },
                proof_digest,
            },
        );
    }
    Ok(links)
}

fn write_ethereum_attestations(
    out: &mut Vec<u8>,
    attestations: &BTreeMap<u64, [u8; 32]>,
    links: &BTreeMap<u64, StoredEthereumLink>,
) -> Result<(), ChainError> {
    let n = u32::try_from(attestations.len()).map_err(|_| ChainError::Snapshot)?;
    if attestations.len() > 100_000 {
        return Err(ChainError::Snapshot);
    }
    push_u32(out, n);
    for (height, digest) in attestations {
        if *height == 0 || *digest == [0u8; 32] || !links.contains_key(height) {
            return Err(ChainError::Snapshot);
        }
        push_u64(out, *height);
        out.extend_from_slice(digest);
    }
    Ok(())
}

fn read_ethereum_attestations(
    rd: &mut Rd<'_>,
    links: &BTreeMap<u64, StoredEthereumLink>,
) -> Result<BTreeMap<u64, [u8; 32]>, ChainError> {
    let n = rd.u32()? as usize;
    if n > 100_000 {
        return Err(ChainError::Snapshot);
    }
    let mut attestations = BTreeMap::new();
    for _ in 0..n {
        let height = rd.u64()?;
        let digest = rd.arr32()?;
        if height == 0
            || digest == [0u8; 32]
            || !links.contains_key(&height)
            || attestations
                .last_key_value()
                .is_some_and(|(stored, _)| height <= *stored)
        {
            return Err(ChainError::Snapshot);
        }
        attestations.insert(height, digest);
    }
    Ok(attestations)
}

pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), ChainError> {
    use std::io::Write;

    let tmp = path.with_extension("arkhe-tmp");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|_| ChainError::Snapshot)?;
    // Own and clean up only the temporary path created by this call. An
    // existing path is refused, including a stale file or a symbolic link.
    let temporary = tempfile::TempPath::try_from_path(tmp).map_err(|_| ChainError::Snapshot)?;
    file.write_all(bytes).map_err(|_| ChainError::Snapshot)?;
    file.sync_all().map_err(|_| ChainError::Snapshot)?;
    drop(file);
    // tempfile uses replacement semantics on Windows as well as Unix. It
    // never deletes the previous destination before attempting replacement.
    temporary.persist(path).map_err(|_| ChainError::Snapshot)?;
    Ok(())
}

fn write_precommits(
    out: &mut Vec<u8>,
    votes: &BTreeMap<(u64, String), crate::StoredPrecommit>,
) -> Result<(), ChainError> {
    let n = u32::try_from(votes.len()).map_err(|_| ChainError::Snapshot)?;
    push_u32(out, n);
    for ((height, validator), stored) in votes {
        if validator.is_empty() || validator.len() > 128 {
            return Err(ChainError::Snapshot);
        }
        if stored.preimage == 1 && stored.round != 0 {
            return Err(ChainError::Snapshot);
        }
        if !matches!(stored.preimage, 1..=4) {
            return Err(ChainError::Snapshot);
        }
        push_u64(out, *height);
        let len = u32::try_from(validator.len()).map_err(|_| ChainError::Snapshot)?;
        push_u32(out, len);
        out.extend_from_slice(validator.as_bytes());
        push_u64(out, stored.round);
        out.extend_from_slice(&stored.block_hash);
        out.extend_from_slice(&stored.signature);
        out.push(stored.preimage);
    }
    Ok(())
}

fn read_precommits(rd: &mut Rd<'_>, rounds: bool) -> Result<Vec<DecodedPrecommit>, ChainError> {
    let n = rd.u32()? as usize;
    // Bound allocation by bytes actually present, including legacy records.
    // A record needs height, id length, at least one id byte, hash and signature.
    let minimum_record = 8 + 4 + 1 + 32 + 64 + if rounds { 8 + 1 } else { 0 };
    if n > (rd.buf.len() - rd.i) / minimum_record {
        return Err(ChainError::Snapshot);
    }
    let mut votes = Vec::with_capacity(n);
    for _ in 0..n {
        let height = rd.u64()?;
        let len = rd.u32()? as usize;
        if len == 0 || len > 128 {
            return Err(ChainError::Snapshot);
        }
        let raw = rd.take(len)?.to_vec();
        let validator_id = std::str::from_utf8(&raw)
            .map_err(|_| ChainError::Snapshot)?
            .to_string();
        let round = if rounds { rd.u64()? } else { 0 };
        let block_hash = rd.arr32()?;
        let signature = rd.take(64)?.try_into().map_err(|_| ChainError::Snapshot)?;
        let preimage = if rounds {
            match rd.take(1)?[0] {
                preimage @ 1..=4 => preimage,
                _ => return Err(ChainError::Snapshot),
            }
        } else {
            1
        };
        if preimage == 1 && round != 0 {
            return Err(ChainError::Snapshot);
        }
        votes.push(DecodedPrecommit {
            vote: crate::Precommit {
                validator_id,
                height,
                round,
                block_hash,
                parts: 1,
                part_hash: block_hash,
                chain_id: crate::CHAIN_ID.to_string(),
                signature,
            },
            preimage,
        });
    }
    Ok(votes)
}

fn write_accounts(out: &mut Vec<u8>, map: &BTreeMap<String, u64>) -> Result<(), ChainError> {
    let n = u32::try_from(map.len()).map_err(|_| ChainError::Snapshot)?;
    push_u32(out, n);
    for (account, value) in map {
        if !account_id(account) {
            return Err(ChainError::Snapshot);
        }
        let len = u32::try_from(account.len()).map_err(|_| ChainError::Snapshot)?;
        push_u32(out, len);
        out.extend_from_slice(account.as_bytes());
        push_u64(out, *value);
    }
    Ok(())
}

fn write_keys<const N: usize>(
    out: &mut Vec<u8>,
    map: &BTreeMap<String, [u8; N]>,
) -> Result<(), ChainError> {
    let n = u32::try_from(map.len()).map_err(|_| ChainError::Snapshot)?;
    push_u32(out, n);
    for (account, key) in map {
        if !account_id(account) {
            return Err(ChainError::Snapshot);
        }
        let len = u32::try_from(account.len()).map_err(|_| ChainError::Snapshot)?;
        push_u32(out, len);
        out.extend_from_slice(account.as_bytes());
        out.extend_from_slice(key);
    }
    Ok(())
}

fn read_keys<const N: usize>(rd: &mut Rd<'_>) -> Result<BTreeMap<String, [u8; N]>, ChainError> {
    let n = rd.u32()? as usize;
    if n > 100_000 {
        return Err(ChainError::Snapshot);
    }
    let mut map = BTreeMap::new();
    for _ in 0..n {
        let len = rd.u32()? as usize;
        if len == 0 || len > 128 {
            return Err(ChainError::Snapshot);
        }
        let raw = rd.take(len)?.to_vec();
        let text = std::str::from_utf8(&raw).map_err(|_| ChainError::Snapshot)?;
        if !account_id(text) {
            return Err(ChainError::Snapshot);
        }
        let key = rd.take(N)?.try_into().map_err(|_| ChainError::Snapshot)?;
        if map.insert(text.to_string(), key).is_some() {
            return Err(ChainError::Snapshot);
        }
    }
    Ok(map)
}

fn read_accounts(rd: &mut Rd<'_>) -> Result<BTreeMap<String, u64>, ChainError> {
    let n = rd.u32()? as usize;
    if n > 100_000 {
        return Err(ChainError::Snapshot);
    }
    let mut map = BTreeMap::new();
    for _ in 0..n {
        let len = rd.u32()? as usize;
        if len == 0 || len > 128 {
            return Err(ChainError::Snapshot);
        }
        let raw = rd.take(len)?.to_vec();
        let text = std::str::from_utf8(&raw).map_err(|_| ChainError::Snapshot)?;
        if !account_id(text) {
            return Err(ChainError::Snapshot);
        }
        let value = rd.u64()?;
        if map.insert(text.to_string(), value).is_some() {
            return Err(ChainError::Snapshot);
        }
    }
    Ok(map)
}

fn push_u32(out: &mut Vec<u8>, n: u32) {
    out.extend_from_slice(&n.to_be_bytes());
}
fn push_u64(out: &mut Vec<u8>, n: u64) {
    out.extend_from_slice(&n.to_be_bytes());
}

struct Rd<'a> {
    buf: &'a [u8],
    i: usize,
}

impl Rd<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], ChainError> {
        let end = self.i.checked_add(n).ok_or(ChainError::Snapshot)?;
        if end > self.buf.len() {
            return Err(ChainError::Snapshot);
        }
        let slice = &self.buf[self.i..end];
        self.i = end;
        Ok(slice)
    }
    fn u32(&mut self) -> Result<u32, ChainError> {
        let bytes: [u8; 4] = self.take(4)?.try_into().map_err(|_| ChainError::Snapshot)?;
        Ok(u32::from_be_bytes(bytes))
    }
    fn u64(&mut self) -> Result<u64, ChainError> {
        let bytes: [u8; 8] = self.take(8)?.try_into().map_err(|_| ChainError::Snapshot)?;
        Ok(u64::from_be_bytes(bytes))
    }
    fn arr32(&mut self) -> Result<[u8; 32], ChainError> {
        self.take(32)?.try_into().map_err(|_| ChainError::Snapshot)
    }
}

use crate::{error::VerifyError, hash::blake3_256, mmr::profile::mmr_size};
use serde::{Deserialize, Serialize};

#[deprecated(
    note = "arkhe-mmr@1 is deprecated; use arkhe_mmr::verify_inclusion_proof_checked and arkhe_mmr::InclusionProof (AKG-MMR-v2)"
)]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProofStep {
    pub kind: String,
    pub direction: String,
    pub hash: [u8; 32],
}

fn leaf_hash(x: &[u8]) -> [u8; 32] {
    let mut b = Vec::with_capacity(1 + x.len());
    b.push(0x00);
    b.extend_from_slice(x);
    blake3_256(&b)
}

fn node_hash(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    let mut b = Vec::with_capacity(65);
    b.push(0x01);
    b.extend_from_slice(l);
    b.extend_from_slice(r);
    blake3_256(&b)
}

fn bag_hash(l: &[u8; 32], r: &[u8; 32], n: usize) -> [u8; 32] {
    let mut b = Vec::with_capacity(73);
    b.push(0x02);
    b.extend_from_slice(&mmr_size(n as u64).to_be_bytes());
    b.extend_from_slice(l);
    b.extend_from_slice(r);
    blake3_256(&b)
}

fn peak_widths(n: usize) -> Vec<usize> {
    let mut out = Vec::new();
    let mut bit = 1usize << (usize::BITS - 1 - n.leading_zeros());
    let mut rem = n;
    while bit > 0 {
        if rem >= bit {
            out.push(bit);
            rem -= bit;
        }
        bit >>= 1;
    }
    out
}

#[allow(deprecated)]
fn perfect_root_and_path(hashes: &[[u8; 32]], mut idx: usize) -> ([u8; 32], Vec<ProofStep>) {
    let mut level = hashes.to_vec();
    let mut steps = Vec::new();
    while level.len() > 1 {
        let sib = idx ^ 1;
        let direction = if sib < idx { "left" } else { "right" };
        steps.push(ProofStep {
            kind: "node".into(),
            direction: direction.into(),
            hash: level[sib],
        });
        level = level
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| node_hash(&p[0], &p[1]))
            .collect();
        idx /= 2;
    }
    (level[0], steps)
}

#[allow(deprecated)]
pub fn build_root_and_proof(
    leaves: &[Vec<u8>],
    target: usize,
) -> Result<([u8; 32], Vec<ProofStep>), VerifyError> {
    if leaves.is_empty() {
        return Err(VerifyError::InvalidInput("empty MMR".into()));
    }
    if target >= leaves.len() {
        return Err(VerifyError::InvalidInput("target out of range".into()));
    }

    let hashes: Vec<[u8; 32]> = leaves.iter().map(|x| leaf_hash(x)).collect();
    let mut peaks = Vec::<(usize, usize, [u8; 32])>::new();
    let mut start = 0;
    for w in peak_widths(leaves.len()) {
        let (r, _) = perfect_root_and_path(&hashes[start..start + w], 0);
        peaks.push((start, w, r));
        start += w;
    }

    let mut root = peaks.last().unwrap().2;
    for p in peaks[..peaks.len() - 1].iter().rev() {
        root = bag_hash(&p.2, &root, leaves.len());
    }

    let (peak_i, start, width) = peaks
        .iter()
        .enumerate()
        .find_map(|(i, (s, w, _))| {
            if *s <= target && target < *s + *w {
                Some((i, *s, *w))
            } else {
                None
            }
        })
        .unwrap();

    let (_, mut proof) = perfect_root_and_path(&hashes[start..start + width], target - start);

    if peak_i < peaks.len() - 1 {
        let mut acc = peaks.last().unwrap().2;
        for p in peaks[peak_i + 1..peaks.len() - 1].iter().rev() {
            acc = bag_hash(&p.2, &acc, leaves.len());
        }
        proof.push(ProofStep {
            kind: "bag".into(),
            direction: "right".into(),
            hash: acc,
        });
    }

    for p in peaks[..peak_i].iter().rev() {
        proof.push(ProofStep {
            kind: "bag".into(),
            direction: "left".into(),
            hash: p.2,
        });
    }

    Ok((root, proof))
}

/// Bags `peaks` right-to-left using the frozen `arkhe-verify-core` (`arkhe-mmr@1`)
/// bagging rule (`BLAKE3(0x02 || mmr_size(leaf_count)_be || left || right)`).
pub fn bag_peaks_v1(leaf_count: usize, peaks: &[[u8; 32]]) -> Result<[u8; 32], VerifyError> {
    if leaf_count == 0 {
        return Err(VerifyError::InvalidInput("empty MMR".into()));
    }
    if (leaf_count as u64) > u64::MAX / 2 {
        return Err(VerifyError::InvalidInput("MMR size overflow".into()));
    }
    if peaks.len() != leaf_count.count_ones() as usize {
        return Err(VerifyError::InvalidInput("invalid peak count".into()));
    }
    let mut root = *peaks.last().unwrap();
    for p in peaks[..peaks.len() - 1].iter().rev() {
        root = bag_hash(p, &root, leaf_count);
    }
    Ok(root)
}

/// Advances peak hashes over `new_leaves` in `O(delta + log N)` time without
/// reading historical leaves.
pub fn advance_v1_peaks<T: AsRef<[u8]>>(
    prev_leaf_count: usize,
    prev_peaks: &[[u8; 32]],
    new_leaves: &[T],
) -> Result<Vec<[u8; 32]>, VerifyError> {
    if prev_peaks.len() != prev_leaf_count.count_ones() as usize {
        return Err(VerifyError::InvalidInput("invalid peak count".into()));
    }
    let final_leaf_count = prev_leaf_count
        .checked_add(new_leaves.len())
        .ok_or_else(|| VerifyError::InvalidInput("MMR size overflow".into()))?;
    if (final_leaf_count as u64) > u64::MAX / 2 {
        return Err(VerifyError::InvalidInput("MMR size overflow".into()));
    }

    let mut peaks = prev_peaks.to_vec();
    for (leaf_count, leaf) in (prev_leaf_count..).zip(new_leaves.iter()) {
        let mut cur = leaf_hash(leaf.as_ref());
        let merges = leaf_count.trailing_ones() as usize;
        for _ in 0..merges {
            let left = peaks.pop().expect("peak count matches leaf_count popcount");
            cur = node_hash(&left, &cur);
        }
        peaks.push(cur);
    }
    Ok(peaks)
}

/// Advances `(prev_leaf_count, prev_peaks)` by appending `new_leaf` and returns
/// `(new_root, new_peaks, rightmost_leaf_proof)` in `O(log N)` time.
#[allow(clippy::type_complexity, deprecated)]
pub fn advance_peaks_and_build_append_proof(
    prev_leaf_count: usize,
    prev_peaks: &[[u8; 32]],
    new_leaf: &[u8],
) -> Result<([u8; 32], Vec<[u8; 32]>, Vec<ProofStep>), VerifyError> {
    if (prev_leaf_count as u64) >= u64::MAX / 2 {
        return Err(VerifyError::InvalidInput("MMR size overflow".into()));
    }
    if prev_peaks.len() != prev_leaf_count.count_ones() as usize {
        return Err(VerifyError::InvalidInput("invalid MMR peak count".into()));
    }
    let new_leaf_count = prev_leaf_count
        .checked_add(1)
        .ok_or_else(|| VerifyError::InvalidInput("MMR size overflow".into()))?;
    if (new_leaf_count as u64) > u64::MAX / 2 {
        return Err(VerifyError::InvalidInput("MMR size overflow".into()));
    }

    let merges = prev_leaf_count.trailing_ones() as usize;
    let mut peaks = Vec::with_capacity(prev_peaks.len() + 1);
    peaks.extend_from_slice(prev_peaks);
    let mut proof = Vec::with_capacity(merges + peaks.len().saturating_sub(merges));
    let mut cur = leaf_hash(new_leaf);

    for _ in 0..merges {
        let left = peaks
            .pop()
            .ok_or_else(|| VerifyError::InvalidInput("invalid MMR peak count".into()))?;
        proof.push(ProofStep {
            kind: "node".into(),
            direction: "left".into(),
            hash: left,
        });
        cur = node_hash(&left, &cur);
    }

    peaks.push(cur);

    let mut root = cur;
    for p in peaks[..peaks.len() - 1].iter().rev() {
        root = bag_hash(p, &root, new_leaf_count);
        proof.push(ProofStep {
            kind: "bag".into(),
            direction: "left".into(),
            hash: *p,
        });
    }

    Ok((root, peaks, proof))
}

/// Builds the exact `(root, Vec<ProofStep>)` for appending `new_leaf` at
/// `target = prev_leaf_count` in `O(log N)` time from persisted `(prev_leaf_count, prev_peaks)`.
///
/// Matches [`build_root_and_proof`] for `target = prev_leaf_count` bit-for-bit.
#[allow(deprecated)]
pub fn build_append_root_and_proof_from_peaks(
    prev_leaf_count: usize,
    prev_peaks: &[[u8; 32]],
    new_leaf: &[u8],
) -> Result<([u8; 32], Vec<ProofStep>), VerifyError> {
    let (root, _peaks, proof) =
        advance_peaks_and_build_append_proof(prev_leaf_count, prev_peaks, new_leaf)?;
    Ok((root, proof))
}

/// Builds the rightmost-leaf proof for an already-checkpointed tree when only the
/// rightmost mountain's leaves and the full peak list are available.
#[allow(deprecated)]
pub fn build_rightmost_proof_from_mountain_leaves<T: AsRef<[u8]>>(
    leaf_count: usize,
    peaks: &[[u8; 32]],
    rightmost_mountain_leaves: &[T],
) -> Result<([u8; 32], Vec<ProofStep>), VerifyError> {
    if leaf_count == 0 {
        return Err(VerifyError::InvalidInput("empty MMR".into()));
    }
    if peaks.len() != leaf_count.count_ones() as usize {
        return Err(VerifyError::InvalidInput("invalid peak count".into()));
    }
    let width = 1usize << leaf_count.trailing_zeros();
    if rightmost_mountain_leaves.len() != width {
        return Err(VerifyError::InvalidInput(
            "rightmost mountain leaf count mismatch".into(),
        ));
    }
    let hashes: Vec<[u8; 32]> = rightmost_mountain_leaves
        .iter()
        .map(|x| leaf_hash(x.as_ref()))
        .collect();
    let (mountain_root, mut proof) = perfect_root_and_path(&hashes, width - 1);
    if Some(&mountain_root) != peaks.last() {
        return Err(VerifyError::InvalidInput(
            "rightmost mountain root does not match persisted peak".into(),
        ));
    }
    let mut root = mountain_root;
    for p in peaks[..peaks.len() - 1].iter().rev() {
        root = bag_hash(p, &root, leaf_count);
        proof.push(ProofStep {
            kind: "bag".into(),
            direction: "left".into(),
            hash: *p,
        });
    }
    Ok((root, proof))
}

#[deprecated(
    note = "arkhe-mmr@1 is deprecated; use arkhe_mmr::verify_inclusion_proof_checked (AKG-MMR-v2)"
)]
#[allow(deprecated)]
pub fn verify_proof(
    leaf: &[u8],
    leaf_count: usize,
    proof: &[ProofStep],
    expected_root: &[u8; 32],
) -> Result<bool, VerifyError> {
    if leaf_count == 0 {
        return Err(VerifyError::InvalidInput("empty MMR".into()));
    }
    // Bound untrusted counts before size arithmetic, including on wasm32.
    if (leaf_count as u64) > u64::MAX / 2 {
        return Err(VerifyError::InvalidInput("MMR size overflow".into()));
    }
    if !valid_shape(leaf_count, proof, None) {
        return Err(VerifyError::InvalidInput("invalid MMR proof shape".into()));
    }
    let mut cur = leaf_hash(leaf);
    for step in proof {
        cur = match (step.kind.as_str(), step.direction.as_str()) {
            ("node", "left") => node_hash(&step.hash, &cur),
            ("node", "right") => node_hash(&cur, &step.hash),
            ("bag", "left") => bag_hash(&step.hash, &cur, leaf_count),
            ("bag", "right") => bag_hash(&cur, &step.hash, leaf_count),
            _ => return Err(VerifyError::InvalidInput("invalid proof step".into())),
        };
    }
    Ok(&cur == expected_root)
}

/// Verify both membership and the claimed leaf position under the frozen profile.
#[deprecated(
    note = "arkhe-mmr@1 is deprecated; use arkhe_mmr::verify_inclusion_proof_checked (AKG-MMR-v2)"
)]
#[allow(deprecated)]
pub fn verify_proof_at(
    leaf: &[u8],
    leaf_count: usize,
    leaf_index: usize,
    proof: &[ProofStep],
    expected_root: &[u8; 32],
) -> Result<bool, VerifyError> {
    if leaf_index >= leaf_count || !valid_shape(leaf_count, proof, Some(leaf_index)) {
        return Err(VerifyError::InvalidInput(
            "invalid MMR leaf position".into(),
        ));
    }
    verify_proof(leaf, leaf_count, proof, expected_root)
}

#[allow(deprecated)]
fn valid_shape(n: usize, proof: &[ProofStep], index: Option<usize>) -> bool {
    if n == 0 || proof.len() > 2 * usize::BITS as usize {
        return false;
    }
    let widths = peak_widths(n);
    let node_count = proof.iter().take_while(|step| step.kind == "node").count();
    let mut start = 0;
    for (peak, &width) in widths.iter().enumerate() {
        let depth = width.trailing_zeros() as usize;
        let right = usize::from(peak + 1 < widths.len());
        if depth == node_count
            && proof.len() == depth + right + peak
            && index.is_none_or(|i| i >= start && i - start < width)
        {
            let offset = index.map(|i| i - start);
            let nodes_ok = proof[..depth].iter().enumerate().all(|(level, step)| {
                step.kind == "node"
                    && match offset {
                        Some(i) => {
                            step.direction
                                == if (i >> level) & 1 == 1 {
                                    "left"
                                } else {
                                    "right"
                                }
                        }
                        None => matches!(step.direction.as_str(), "left" | "right"),
                    }
            });
            let bags_ok = proof[depth..].iter().enumerate().all(|(i, step)| {
                step.kind == "bag"
                    && step.direction
                        == if right == 1 && i == 0 {
                            "right"
                        } else {
                            "left"
                        }
            });
            if nodes_ok && bags_ok {
                return true;
            }
        }
        start += width;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_mmr::Mmr;

    fn test_leaf(index: usize) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"AKG:TEST:MMR-LEAF:v1\0");
        h.update(&(index as u64).to_be_bytes());
        *h.finalize().as_bytes()
    }

    #[test]
    fn incremental_append_matches_full_rebuild_up_to_2048_leaves() {
        let mut leaves: Vec<Vec<u8>> = Vec::with_capacity(2048);
        let mut peaks: Vec<[u8; 32]> = Vec::new();
        let mut mmr = Mmr::new();

        for i in 0..2048usize {
            let leaf = test_leaf(i);
            let prev_count = leaves.len();

            // Test both build_append_root_and_proof_from_peaks and advance_peaks_and_build_append_proof.
            let (inc_root, inc_proof) =
                build_append_root_and_proof_from_peaks(prev_count, &peaks, &leaf).unwrap();
            let (adv_root, new_peaks, adv_proof) =
                advance_peaks_and_build_append_proof(prev_count, &peaks, &leaf).unwrap();

            assert_eq!(inc_root, adv_root, "root mismatch at leaf {i}");
            assert_eq!(inc_proof, adv_proof, "proof mismatch at leaf {i}");
            assert_eq!(
                bag_peaks_v1(prev_count + 1, &new_peaks).unwrap(),
                adv_root,
                "bag_peaks_v1 mismatch at leaf {i}"
            );

            mmr.append(leaf);
            assert_eq!(new_peaks, mmr.peaks(), "peaks differ from Mmr at leaf {i}");
            leaves.push(leaf.to_vec());
            peaks = new_peaks;

            // Verify every proof with verify_proof_at.
            assert!(
                verify_proof_at(&leaf, leaves.len(), i, &adv_proof, &adv_root).unwrap(),
                "verify_proof_at failed at leaf {i}"
            );

            // Check exact bit-for-bit equality with build_root_and_proof on every leaf up to 256,
            // plus every power-of-two boundary (2^k - 1, 2^k, 2^k + 1) and periodic samples up to 2048.
            let n = leaves.len();
            let near_pow2 = n.is_power_of_two()
                || (n + 1).is_power_of_two()
                || (n > 1 && (n - 1).is_power_of_two());
            if n <= 256 || near_pow2 || n % 17 == 0 {
                let (full_root, full_proof) = build_root_and_proof(&leaves, i).unwrap();
                assert_eq!(adv_root, full_root, "root differs from full build at n={n}");
                assert_eq!(
                    adv_proof, full_proof,
                    "proof differs from full build at n={n}"
                );
            }
        }
    }

    #[test]
    fn advance_v1_peaks_matches_full_build_for_multi_leaf_batches() {
        let all_leaves: Vec<Vec<u8>> = (0..512).map(|i| test_leaf(i).to_vec()).collect();
        let batch_sizes = [
            0usize, 1, 1, 2, 3, 4, 7, 8, 9, 15, 16, 31, 32, 63, 64, 128, 128,
        ];
        let mut cursor = 0usize;
        let mut peaks: Vec<[u8; 32]> = Vec::new();

        for batch in batch_sizes {
            let end = (cursor + batch).min(all_leaves.len());
            let delta = &all_leaves[cursor..end];
            peaks = advance_v1_peaks(cursor, &peaks, delta).unwrap();
            cursor = end;
            if cursor > 0 {
                let root = bag_peaks_v1(cursor, &peaks).unwrap();
                let (full_root, full_proof) =
                    build_root_and_proof(&all_leaves[..cursor], cursor - 1).unwrap();
                assert_eq!(root, full_root, "batch root mismatch at cursor={cursor}");

                let width = 1usize << cursor.trailing_zeros();
                let (rm_root, rm_proof) = build_rightmost_proof_from_mountain_leaves(
                    cursor,
                    &peaks,
                    &all_leaves[cursor - width..cursor],
                )
                .unwrap();
                assert_eq!(rm_root, full_root);
                assert_eq!(rm_proof, full_proof);
                assert!(verify_proof_at(
                    &all_leaves[cursor - 1],
                    cursor,
                    cursor - 1,
                    &rm_proof,
                    &rm_root
                )
                .unwrap());
            }
        }
        assert_eq!(cursor, 512);
    }

    #[test]
    fn build_rightmost_proof_matches_full_build_across_1_to_256() {
        let all_leaves: Vec<Vec<u8>> = (0..256).map(|i| test_leaf(i).to_vec()).collect();
        let mut peaks: Vec<[u8; 32]> = Vec::new();
        for n in 1..=256usize {
            peaks = advance_v1_peaks(n - 1, &peaks, &all_leaves[n - 1..n]).unwrap();
            let width = 1usize << n.trailing_zeros();
            let (rm_root, rm_proof) =
                build_rightmost_proof_from_mountain_leaves(n, &peaks, &all_leaves[n - width..n])
                    .unwrap();
            let (full_root, full_proof) = build_root_and_proof(&all_leaves[..n], n - 1).unwrap();
            assert_eq!(rm_root, full_root, "rightmost root mismatch at n={n}");
            assert_eq!(rm_proof, full_proof, "rightmost proof mismatch at n={n}");
        }
    }

    #[test]
    fn incremental_helpers_reject_invalid_inputs() {
        let leaf = test_leaf(0);
        // Wrong peak count for prev_leaf_count = 0 or 3.
        assert!(build_append_root_and_proof_from_peaks(0, &[[0u8; 32]], &leaf).is_err());
        assert!(build_append_root_and_proof_from_peaks(3, &[[0u8; 32]], &leaf).is_err());
        assert!(advance_v1_peaks(3, &[[0u8; 32]], &[leaf]).is_err());
        // Empty MMR for bag_peaks_v1 and build_rightmost_proof_from_mountain_leaves.
        assert!(bag_peaks_v1(0, &[]).is_err());
        assert!(build_rightmost_proof_from_mountain_leaves::<[u8; 32]>(0, &[], &[]).is_err());
        // Mismatched rightmost mountain peak.
        assert!(build_rightmost_proof_from_mountain_leaves(1, &[[0xffu8; 32]], &[leaf]).is_err());
    }
}

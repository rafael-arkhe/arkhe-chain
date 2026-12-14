use arkhe_verify_core::mmr::{
    verify_consistency_proof_checked, verify_inclusion_proof_bytes_checked,
    verify_inclusion_proof_checked, Mmr, MmrError, AKG_MMR_V2_PROFILE_ID,
};

#[test]
fn akg_mmr_v2_inclusion_and_consistency_roundtrip_under_default_features() {
    for n in [1usize, 3, 4, 5, 7, 13] {
        let mut mmr = Mmr::new();
        let leaves: Vec<[u8; 32]> = (1..=n)
            .map(|i| {
                let mut b = [0u8; 32];
                b[31] = i as u8;
                mmr.append(b);
                b
            })
            .collect();
        let root = mmr.root();

        for (i, leaf) in leaves.iter().enumerate() {
            let proof = mmr.generate_proof(i).unwrap();
            assert_eq!(proof.profile, AKG_MMR_V2_PROFILE_ID);
            assert!(verify_inclusion_proof_checked(leaf, &proof, &root).is_ok());
            assert!(verify_inclusion_proof_bytes_checked(leaf, &proof, &root).is_ok());

            let mut bad_leaf = *leaf;
            bad_leaf[0] ^= 1;
            assert_eq!(
                verify_inclusion_proof_checked(&bad_leaf, &proof, &root),
                Err(MmrError::RootMismatch)
            );

            let mut bad_profile = proof.clone();
            bad_profile.profile = "arkhe-mmr@1".to_string();
            assert!(matches!(
                verify_inclusion_proof_checked(leaf, &bad_profile, &root),
                Err(MmrError::InvalidProfile { .. })
            ));

            let mut empty_profile = proof.clone();
            empty_profile.profile = String::new();
            assert!(matches!(
                verify_inclusion_proof_checked(leaf, &empty_profile, &root),
                Err(MmrError::InvalidProfile { .. })
            ));
        }
    }

    // Consistency proof M -> N
    let mut old_mmr = Mmr::new();
    let mut new_mmr = Mmr::new();
    for i in 0..5u8 {
        let leaf = [i + 1; 32];
        old_mmr.append(leaf);
        new_mmr.append(leaf);
    }
    for i in 5..11u8 {
        new_mmr.append([i + 1; 32]);
    }
    let consistency = new_mmr.generate_consistency_proof(5).unwrap();
    assert_eq!(consistency.profile, AKG_MMR_V2_PROFILE_ID);
    assert!(
        verify_consistency_proof_checked(&old_mmr.root(), &new_mmr.root(), &consistency).is_ok()
    );

    let mut bad_consistency_profile = consistency.clone();
    bad_consistency_profile.profile = "arkhe-mmr@1".to_string();
    assert!(matches!(
        verify_consistency_proof_checked(
            &old_mmr.root(),
            &new_mmr.root(),
            &bad_consistency_profile
        ),
        Err(MmrError::InvalidProfile { .. })
    ));
}

#[cfg(feature = "legacy-mmr-v1")]
#[allow(deprecated)]
mod legacy_v1_tests {
    use arkhe_verify_core::mmr::{build_root_and_proof, verify_proof, verify_proof_at};

    #[test]
    fn proof_roundtrip_for_1_3_4_5_7_leaves() {
        for n in [1usize, 3, 4, 5, 7] {
            let leaves = (1..=n)
                .map(|i| {
                    let mut b = vec![0u8; 32];
                    b[31] = i as u8;
                    b
                })
                .collect::<Vec<_>>();

            for i in 0..n {
                let (root, proof) = build_root_and_proof(&leaves, i).unwrap();
                assert!(verify_proof(&leaves[i], n, &proof, &root).unwrap());
                assert!(verify_proof_at(&leaves[i], n, i, &proof, &root).unwrap());
                let mut changed = leaves[i].clone();
                changed[0] ^= 1;
                assert!(!verify_proof_at(&changed, n, i, &proof, &root).unwrap());
                for j in 0..n {
                    if i != j {
                        assert!(verify_proof_at(&leaves[i], n, j, &proof, &root).is_err());
                    }
                }
                for position in 0..proof.len() {
                    let mut changed = proof.clone();
                    changed[position].hash[0] ^= 1;
                    assert!(!verify_proof(&leaves[i], n, &changed, &root).unwrap());
                }
                let mut extra = proof.clone();
                extra.push(arkhe_verify_core::mmr::ProofStep {
                    kind: "node".into(),
                    direction: "left".into(),
                    hash: [0; 32],
                });
                assert!(verify_proof_at(&leaves[i], n, i, &extra, &root).is_err());
            }
        }
    }

    #[test]
    fn single_leaf_root_cannot_claim_a_larger_tree_or_unbounded_count() {
        let (root, proof) = build_root_and_proof(&[b"leaf".to_vec()], 0).unwrap();
        assert!(verify_proof(b"leaf", 7, &proof, &root).is_err());
        assert!(verify_proof(b"leaf", usize::MAX, &proof, &root).is_err());
        assert!(verify_proof_at(b"leaf", 0, 0, &proof, &root).is_err());
    }
}

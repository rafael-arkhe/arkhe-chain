use arkhe_verify_core::mmr::{
    verify_consistency_proof_checked, verify_inclusion_proof_bytes_checked,
    verify_inclusion_proof_checked, InclusionProof, Mmr, MmrError, AKG_MMR_V2_PROFILE_ID,
    MAX_INCLUSION_PROOF_HASHES,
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
            assert_eq!(
                verify_inclusion_proof_bytes_checked(&bad_leaf, &proof, &root),
                Err(MmrError::RootMismatch)
            );

            for j in 0..n {
                if i != j {
                    let mut wrong_idx = proof.clone();
                    wrong_idx.leaf_index = j as u64;
                    assert!(verify_inclusion_proof_bytes_checked(leaf, &wrong_idx, &root).is_err());
                }
            }

            for position in 0..proof.hashes.len() {
                let mut changed = proof.clone();
                changed.hashes[position][0] ^= 1;
                assert_eq!(
                    verify_inclusion_proof_bytes_checked(leaf, &changed, &root),
                    Err(MmrError::RootMismatch)
                );
            }

            let mut extra = proof.clone();
            extra.hashes.push([0; 32]);
            extra.directions.push("left".into());
            assert!(verify_inclusion_proof_bytes_checked(leaf, &extra, &root).is_err());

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

#[test]
fn single_leaf_root_cannot_claim_a_larger_tree_or_unbounded_count() {
    let mmr = Mmr::from_raw_leaves(&[b"leaf".as_slice()]);
    let root = mmr.root();
    let proof = mmr.generate_proof(0).unwrap();

    let mut larger = proof.clone();
    larger.total_leaves = 7;
    assert!(verify_inclusion_proof_bytes_checked(b"leaf", &larger, &root).is_err());

    let mut empty = proof.clone();
    empty.total_leaves = 0;
    assert_eq!(
        verify_inclusion_proof_bytes_checked(b"leaf", &empty, &root),
        Err(MmrError::EmptyTree)
    );

    let oversized = InclusionProof {
        profile: AKG_MMR_V2_PROFILE_ID.into(),
        leaf_index: 0,
        total_leaves: 1,
        hashes: vec![[0u8; 32]; MAX_INCLUSION_PROOF_HASHES + 1],
        directions: vec!["left".into(); MAX_INCLUSION_PROOF_HASHES + 1],
    };
    assert!(matches!(
        verify_inclusion_proof_bytes_checked(b"leaf", &oversized, &root),
        Err(MmrError::ProofSizeLimitExceeded { .. })
    ));
}

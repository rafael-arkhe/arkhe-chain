use arkhe_verify_core::mmr::{
    verify_inclusion_proof_bytes_checked, InclusionProof, Mmr, MmrError, AKG_MMR_V2_PROFILE_ID,
    MAX_INCLUSION_PROOF_HASHES,
};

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

        let mmr = Mmr::from_raw_leaves(&leaves);
        let root = mmr.root();

        for i in 0..n {
            let proof = mmr.generate_proof(i).unwrap();
            assert_eq!(proof.profile, AKG_MMR_V2_PROFILE_ID);
            assert!(verify_inclusion_proof_bytes_checked(&leaves[i], &proof, &root).is_ok());

            let mut changed = leaves[i].clone();
            changed[0] ^= 1;
            assert_eq!(
                verify_inclusion_proof_bytes_checked(&changed, &proof, &root),
                Err(MmrError::RootMismatch)
            );

            for j in 0..n {
                if i != j {
                    let mut wrong_idx = proof.clone();
                    wrong_idx.leaf_index = j as u64;
                    assert!(
                        verify_inclusion_proof_bytes_checked(&leaves[i], &wrong_idx, &root)
                            .is_err()
                    );
                }
            }

            for position in 0..proof.hashes.len() {
                let mut changed = proof.clone();
                changed.hashes[position][0] ^= 1;
                assert_eq!(
                    verify_inclusion_proof_bytes_checked(&leaves[i], &changed, &root),
                    Err(MmrError::RootMismatch)
                );
            }

            let mut extra = proof.clone();
            extra.hashes.push([0; 32]);
            extra.directions.push("left".into());
            assert!(verify_inclusion_proof_bytes_checked(&leaves[i], &extra, &root).is_err());

            let mut legacy_profile = proof.clone();
            legacy_profile.profile = "arkhe-mmr@1".into();
            assert!(matches!(
                verify_inclusion_proof_bytes_checked(&leaves[i], &legacy_profile, &root),
                Err(MmrError::InvalidProfile { .. })
            ));
        }
    }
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

use arkhe_verify_core::mmr::{build_root_and_proof, verify_proof};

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
        }
    }
}

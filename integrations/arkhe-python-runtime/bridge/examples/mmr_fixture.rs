fn main() {
    let leaves: [&[u8]; 3] = [b"one", b"two", b"three"];
    let mmr = arkhe_verify_core::mmr::Mmr::from_raw_leaves(&leaves);
    let root = mmr.root();
    let proof = mmr.generate_proof(1).unwrap();
    println!(
        "{}",
        serde_json::json!({
            "profile": arkhe_verify_core::mmr::AKG_MMR_V2_PROFILE_ID,
            "leaf": leaves[1],
            "proof": proof,
            "root": root,
        })
    );
}

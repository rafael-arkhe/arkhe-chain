fn main() {
    let leaves = vec![b"one".to_vec(), b"two".to_vec(), b"three".to_vec()];
    let mmr = arkhe_verify_core::mmr::Mmr::from_raw_leaves(&leaves);
    let root = mmr.root();
    let proof = mmr.generate_proof(1).unwrap();
    println!(
        "{}",
        serde_json::json!({"leaf": leaves[1], "proof": proof, "root": root})
    );
}

pub fn compute_cid_v1(data: &[u8]) -> String {
    let hash = blake3::hash(data);
    format!("bafk{}", hex::encode(hash.as_bytes()))
}

mod hex {
    pub fn encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }
}

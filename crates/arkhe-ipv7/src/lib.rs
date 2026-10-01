use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IPv7Packet {
    pub version: u8,
    pub source: String,
    pub destination: String,
    pub payload: Vec<u8>,
}

impl IPv7Packet {
    pub fn new(
        source: impl Into<String>,
        destination: impl Into<String>,
        payload: Vec<u8>,
    ) -> Self {
        Self {
            version: 7,
            source: source.into(),
            destination: destination.into(),
            payload,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ipv7_packet() {
        let pkt = IPv7Packet::new("arkhe:node1", "arkhe:node2", vec![1, 2, 3]);
        assert_eq!(pkt.version, 7);
    }
}

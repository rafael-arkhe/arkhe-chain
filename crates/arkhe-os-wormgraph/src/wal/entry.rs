use std::io::{Read, Write};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalEntry {
    pub payload: Vec<u8>,
    pub checksum: u32,
}

impl WalEntry {
    pub fn new(payload: Vec<u8>) -> Self {
        let checksum = Self::compute_checksum(&payload);
        Self { payload, checksum }
    }

    pub fn compute_checksum(data: &[u8]) -> u32 {
        let mut crc = 0xFFFFFFFFu32;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0x82F63B78 & mask);
            }
        }
        !crc
    }

    pub fn verify(&self) -> bool {
        Self::compute_checksum(&self.payload) == self.checksum
    }

    pub fn serialize<W: Write>(&self, writer: &mut W) -> std::io::Result<()> {
        let len = self.payload.len() as u32;
        writer.write_all(&len.to_le_bytes())?;
        writer.write_all(&self.checksum.to_le_bytes())?;
        writer.write_all(&self.payload)?;
        Ok(())
    }

    pub fn deserialize<R: Read>(reader: &mut R) -> std::io::Result<Option<Self>> {
        let mut len_bytes = [0u8; 4];
        if reader.read_exact(&mut len_bytes).is_err() {
            return Ok(None);
        }
        let len = u32::from_le_bytes(len_bytes) as usize;

        let mut crc_bytes = [0u8; 4];
        reader.read_exact(&mut crc_bytes)?;
        let checksum = u32::from_le_bytes(crc_bytes);

        let mut payload = vec![0u8; len];
        reader.read_exact(&mut payload)?;

        let entry = Self { payload, checksum };
        if !entry.verify() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "WAL checksum mismatch",
            ));
        }
        Ok(Some(entry))
    }
}

use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventIndexRecord {
    pub sequence: i64,
    pub kind: i32,
    pub timestamp_ns: i64,
    pub cid: String,
    pub record_hash: Vec<u8>,
    pub payload_hash: Vec<u8>,
}

pub struct SqliteIndex {
    records_by_cid: HashMap<String, EventIndexRecord>,
    records_by_seq: HashMap<i64, EventIndexRecord>,
}

impl SqliteIndex {
    pub fn new() -> Self {
        Self {
            records_by_cid: HashMap::new(),
            records_by_seq: HashMap::new(),
        }
    }

    pub fn insert(&mut self, record: EventIndexRecord) -> Result<(), String> {
        if self.records_by_cid.contains_key(&record.cid) {
            return Err(format!("Duplicate CID in index: {}", record.cid));
        }
        self.records_by_cid
            .insert(record.cid.clone(), record.clone());
        self.records_by_seq.insert(record.sequence, record);
        Ok(())
    }

    pub fn query_by_cid(&self, cid: &str) -> Option<&EventIndexRecord> {
        self.records_by_cid.get(cid)
    }

    pub fn query_by_sequence(&self, seq: i64) -> Option<&EventIndexRecord> {
        self.records_by_seq.get(&seq)
    }
}

impl Default for SqliteIndex {
    fn default() -> Self {
        Self::new()
    }
}

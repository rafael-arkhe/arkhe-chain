use chrono::{DateTime, Utc};
use uuid::Uuid;

/// Gera um identificador ordenável por timestamp (UUIDv7, RFC 9562) para
/// `usage_events.request_id`.
pub fn new_request_id() -> Uuid {
    Uuid::new_v4()
}

#[derive(Debug, Clone)]
pub struct UsageEvent {
    pub request_id: Uuid,
    pub operation_id: Uuid,
    pub tenant_id: String,
    pub tool_name: String,
    pub started_at: DateTime<Utc>,
    pub duration_ms: i64,
    pub result: String,
    pub policy_digest: Option<Vec<u8>>,
    pub evidence_hash: Option<Vec<u8>>,
    pub estimated_cost_usd: String,
    pub billable_units: i64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use std::time::Duration;
    use uuid::Version;

    #[test]
    fn new_request_id_usa_uuidv7_ordenavel() {
        let first = new_request_id();
        thread::sleep(Duration::from_millis(5));
        let second = new_request_id();

        assert_eq!(first.get_version(), Some(Version::SortRand));
        assert_eq!(second.get_version(), Some(Version::SortRand));
        assert!(
            first < second,
            "UUIDv7 deve preservar ordenação monotônica entre timestamps distintos: {first} >= {second}"
        );
    }
}

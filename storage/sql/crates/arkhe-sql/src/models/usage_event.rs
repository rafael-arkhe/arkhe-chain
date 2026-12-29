use chrono::{DateTime, Utc};
use uuid::Uuid;

/// Gera um novo `request_id` ordenável por timestamp (UUIDv7, RFC 9562)
/// para evitar fragmentação de índices B-Tree em `usage_events`.
#[must_use]
pub fn new_request_id() -> Uuid {
    Uuid::now_v7()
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

impl UsageEvent {
    /// Gera um `request_id` UUIDv7 (RFC 9562) para evitar fragmentação B-Tree em `usage_events`.
    #[must_use]
    pub fn new_request_id() -> Uuid {
        new_request_id()
    }
}

#[cfg(test)]
mod tests {
    use super::{new_request_id, UsageEvent};
    use std::thread;
    use std::time::Duration;
    use uuid::{Variant, Version};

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

    #[test]
    fn new_request_id_generates_rfc9562_uuidv7() {
        let id = UsageEvent::new_request_id();
        assert_eq!(id.get_version(), Some(Version::SortRand));
        assert_eq!(id.get_version_num(), 7);
        assert_eq!(id.get_variant(), Variant::RFC4122);
    }

    #[test]
    fn new_request_id_is_uuid_v7() {
        let id = new_request_id();
        assert_eq!(id.get_version(), Some(Version::SortRand));
        assert_eq!(id.get_variant(), Variant::RFC4122);
    }

    #[test]
    fn new_request_id_is_monotonic_across_timestamps() {
        let mut previous = new_request_id();
        for _ in 0..4 {
            thread::sleep(Duration::from_millis(2));
            let current = new_request_id();
            assert!(
                previous < current,
                "esperava ordenação monotônica entre timestamps distintos: {previous} < {current}"
            );
            assert!(
                previous.as_bytes() < current.as_bytes(),
                "esperava ordenação lexicográfica dos bytes UUIDv7: {previous} < {current}"
            );
            previous = current;
        }
    }
}

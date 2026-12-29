use chrono::{DateTime, Utc};
use uuid::Uuid;

/// Gera um novo `request_id` ordenável por timestamp (UUIDv7, RFC 9562)
/// para evitar fragmentação de índices B-Tree em `usage_events`.
pub fn new_request_id() -> Uuid {
    // Implementação provisória fail-first (substituída por Uuid::now_v7() no commit seguinte).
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
    use super::new_request_id;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn new_request_id_is_uuid_v7() {
        let id = new_request_id();
        assert_eq!(id.get_version(), Some(uuid::Version::SortRand));
        assert_eq!(id.get_variant(), uuid::Variant::RFC4122);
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

use chrono::{DateTime, Utc};
use uuid::Uuid;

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
        Uuid::now_v7()
    }
}

#[cfg(test)]
mod tests {
    use super::UsageEvent;
    use uuid::{Variant, Version};

    #[test]
    fn new_request_id_generates_rfc9562_uuidv7() {
        let id = UsageEvent::new_request_id();
        assert_eq!(id.get_version(), Some(Version::SortRand));
        assert_eq!(id.get_version_num(), 7);
        assert_eq!(id.get_variant(), Variant::RFC4122);
    }
}

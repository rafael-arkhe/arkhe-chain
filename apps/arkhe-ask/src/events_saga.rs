//! Adaptadores de compensação Saga, DLQ e barramento `KafkaBus` para `arkhe-ask`.

use async_trait::async_trait;

pub use crate::events::{run_saga_compensation_reconciler, KafkaBus, SagaCompensationReconciler};

/// Sink for Kafka dead-letter publication of permanent poison-pill records.
#[async_trait]
pub trait DlqPublisher: Send + Sync {
    async fn publish_dlq(
        &self,
        source_partition: i32,
        source_offset: i64,
        reason: &'static str,
        key: Option<Vec<u8>>,
        value: Option<Vec<u8>>,
    ) -> Result<(), String>;
}

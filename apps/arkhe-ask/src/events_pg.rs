//! Adaptador PostgreSQL `PgProofJournal` e execução SQL de lotes selados para `arkhe-ask`.

pub use crate::events::{PgProofJournal, SealedBatchSqlExecutor, MARK_EVENTS_SEALED_BATCH_SQL};

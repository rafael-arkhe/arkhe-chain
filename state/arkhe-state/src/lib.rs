//! Resume of work. Distinct from the audit log and from consensus.
//!
//! `Kind::Journal` reads active fenced PostgreSQL dispatch state (`broker_dispatches`)
//! so interrupted workers recover cleanly without re-executing committed or
//! uncertain effects. `Kind::Atomic` remains unimplemented.

pub mod atomic;
pub mod journal;

use std::{env, thread};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Atomic,
    Journal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnavailableReason {
    NotImplemented,
    NotConfigured,
    StorageError,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resume {
    Unavailable(UnavailableReason),
    Journal(journal::JournalResumeState),
}

/// Async entry point for resuming `Kind::Journal` from an existing PostgreSQL pool.
pub async fn resume_journal(pool: &sqlx::PgPool, tenant_id: &str) -> Result<Resume, String> {
    journal::load_fenced_journal_state(pool, tenant_id)
        .await
        .map(Resume::Journal)
}

/// Resume work from the configured store.
///
/// For `Kind::Journal`, reads `ARKHE_STATE_DATABASE_URL` (falling back to
/// `DATABASE_URL`) and `ARKHE_TENANT_ID` to load active fenced PostgreSQL
/// dispatch state. Fails closed with `Unavailable(NotConfigured)` when unset
/// or `Unavailable(StorageError)` on database failure.
pub fn resume(kind: Kind) -> Resume {
    match kind {
        Kind::Atomic => Resume::Unavailable(UnavailableReason::NotImplemented),
        Kind::Journal => {
            let url = env::var("ARKHE_STATE_DATABASE_URL")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .or_else(|| {
                    env::var("DATABASE_URL")
                        .ok()
                        .filter(|v| !v.trim().is_empty())
                });
            let tenant = env::var("ARKHE_TENANT_ID")
                .ok()
                .filter(|v| !v.trim().is_empty());
            let (Some(url), Some(tenant)) = (url, tenant) else {
                return Resume::Unavailable(UnavailableReason::NotConfigured);
            };
            // Run on a dedicated thread so callers inside an existing Tokio runtime
            // never hit "Cannot start a runtime from within a runtime".
            let handle = thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())?;
                rt.block_on(journal::load_fenced_journal_state_from_url(&url, &tenant))
            });
            match handle.join() {
                Ok(Ok(state)) => Resume::Journal(state),
                Ok(Err(_)) | Err(_) => Resume::Unavailable(UnavailableReason::StorageError),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_stays_unimplemented_and_unconfigured_journal_fails_closed() {
        assert_eq!(
            resume(Kind::Atomic),
            Resume::Unavailable(UnavailableReason::NotImplemented)
        );
        // When no database env is set, Kind::Journal reports NotConfigured.
        if env::var("ARKHE_STATE_DATABASE_URL").is_err() && env::var("DATABASE_URL").is_err() {
            assert_eq!(
                resume(Kind::Journal),
                Resume::Unavailable(UnavailableReason::NotConfigured)
            );
        }
    }

    #[test]
    fn resume_state_skips_committed_and_uncertain_effects() {
        let state = journal::JournalResumeState {
            tenant_id: "t1".into(),
            highest_fence: journal::Tx(3),
            active: vec![journal::FencedDispatchRecord {
                caller: "op".into(),
                operation_id: [1u8; 32],
                binding_digest: [2u8; 32],
                fence: journal::Tx(2),
                status: journal::DispatchStatus::Uncertain,
                has_receipt: false,
            }],
            completed_operations: vec![("op".into(), [9u8; 32])],
        };
        assert!(state.should_skip_execution("op", &[1u8; 32]));
        assert!(state.should_skip_execution("op", &[9u8; 32]));
        assert!(!state.should_skip_execution("op", &[7u8; 32]));
        assert_eq!(state.uncertain_dispatches().count(), 1);
    }
}

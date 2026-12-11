#![cfg(feature = "sqlite-broker")]

use arkhe_core::Digest32;
use arkhe_kernel::{
    broker::{DispatchJournal, Reservation},
    broker_sqlite::{
        AuthenticatedOperator, ReconciliationVerdictKind, SqliteDispatchJournal,
    },
};

#[test]
fn open_halted_list_and_reconcile_uncertain_across_restarts() {
    let path = std::env::temp_dir().join(format!(
        "arkhe-broker-reconcile-{}.sqlite",
        uuid::Uuid::new_v4()
    ));
    let op_complete = Digest32([0x11; 32]);
    let op_fail = Digest32([0x22; 32]);
    let binding = Digest32([0xaa; 32]);
    let operator = AuthenticatedOperator::from_verified_boundary("operator:oncall-1").unwrap();

    // 1. Fresh DB opened via open_halted starts with kill switch engaged (fail-closed).
    {
        let mut journal = SqliteDispatchJournal::open_halted(&path).unwrap();
        assert!(journal.global_kill_switch_state().unwrap().engaged);
        assert!(journal.reserve("svc", op_complete, binding).is_err());

        // Disengage kill switch as authenticated operator.
        let ks = journal
            .disengage_global_kill_switch_as(&operator, "initial activation", 1_000)
            .unwrap();
        assert!(!ks.engaged);

        // Reserve two operations and drop without calling complete() (simulating crash/timeout).
        assert!(matches!(
            journal.reserve("svc", op_complete, binding).unwrap(),
            Reservation::Acquired
        ));
        assert!(matches!(
            journal.reserve("svc", op_fail, binding).unwrap(),
            Reservation::Acquired
        ));
    }

    // 2. After restart, both slots remain UNCERTAIN and appear in list_uncertain().
    {
        let mut reopened = SqliteDispatchJournal::open_halted(&path).unwrap();
        let uncertain = reopened.list_uncertain().unwrap();
        assert_eq!(uncertain.len(), 2);
        assert!(uncertain.iter().any(|u| u.operation == op_complete));
        assert!(uncertain.iter().any(|u| u.operation == op_fail));

        // Automatic retry returns Reservation::Uncertain (never re-acquires).
        assert!(matches!(
            reopened.reserve("svc", op_complete, binding).unwrap(),
            Reservation::Uncertain
        ));

        // Re-engaging kill switch does NOT block operator reconciliation of existing UNCERTAIN slots.
        reopened
            .engage_global_kill_switch_as(&operator, "incident halt", 2_000)
            .unwrap();

        // Binding mismatch is rejected fail-closed.
        assert!(reopened
            .reconcile_uncertain(
                "svc",
                op_complete,
                Digest32([0xff; 32]),
                ReconciliationVerdictKind::Completed,
                &operator,
                Digest32([0x33; 32]),
                "{}",
                b"ok",
                3_000,
            )
            .is_err());

        // Reconcile op_complete as COMPLETED.
        let rec_ok = reopened
            .reconcile_uncertain(
                "svc",
                op_complete,
                binding,
                ReconciliationVerdictKind::Completed,
                &operator,
                Digest32([0x33; 32]),
                "{\"verdict\":\"completed\"}",
                b"provider-receipt-1",
                3_000,
            )
            .unwrap();
        assert_eq!(rec_ok.verdict, ReconciliationVerdictKind::Completed);

        // Reconcile op_fail as FAILED.
        let rec_fail = reopened
            .reconcile_uncertain(
                "svc",
                op_fail,
                binding,
                ReconciliationVerdictKind::Failed,
                &operator,
                Digest32([0x44; 32]),
                "{\"verdict\":\"failed\"}",
                b"RECONCILED_FAILED:timeout",
                3_001,
            )
            .unwrap();
        assert_eq!(rec_fail.verdict, ReconciliationVerdictKind::Failed);

        // No UNCERTAIN rows remain; re-reconciling fails.
        assert!(reopened.list_uncertain().unwrap().is_empty());
        assert!(reopened
            .reconcile_uncertain(
                "svc",
                op_complete,
                binding,
                ReconciliationVerdictKind::Completed,
                &operator,
                Digest32([0x55; 32]),
                "{}",
                b"dup",
                3_002,
            )
            .is_err());

        // Disengage kill switch and verify post-reconciliation reserve semantics.
        reopened
            .disengage_global_kill_switch_as(&operator, "resume", 4_000)
            .unwrap();
        assert!(matches!(
            reopened.reserve("svc", op_complete, binding).unwrap(),
            Reservation::Replay(r) if r == b"provider-receipt-1"
        ));
        let err = match reopened.reserve("svc", op_fail, binding) {
            Err(e) => e,
            Ok(_) => panic!("expected reconciled-failed slot to reject reserve"),
        };
        assert!(
            err.contains("reconciled as failed"),
            "unexpected error for failed slot: {err}"
        );
    }

    let _ = std::fs::remove_file(path);
}

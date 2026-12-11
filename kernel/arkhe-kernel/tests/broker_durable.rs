#![cfg(feature = "sqlite-broker")]
use arkhe_core::Digest32;
use arkhe_kernel::{
    broker::{DispatchJournal, Reservation},
    broker_sqlite::SqliteDispatchJournal,
};
use std::sync::{Arc, Barrier};

#[test]
fn reopen_preserves_success_uncertainty_conflict_and_closed_consumption() {
    let path = std::env::temp_dir().join(format!("arkhe-broker-{}.sqlite", uuid::Uuid::new_v4()));
    let op = Digest32([1; 32]);
    let binding = Digest32([2; 32]);
    let closed = Digest32([3; 32]);
    {
        let mut owner = SqliteDispatchJournal::open(&path).unwrap();
        assert!(matches!(
            owner
                .reserve_payment("a", op, binding, closed, None)
                .unwrap(),
            Reservation::Acquired
        ));
        let mut other = SqliteDispatchJournal::open(&path).unwrap();
        assert!(matches!(
            other
                .reserve_payment("a", op, binding, closed, None)
                .unwrap(),
            Reservation::Uncertain
        ));
        assert!(other.complete("a", op, binding, b"fake").is_err());
        assert!(other
            .reserve_payment("a", Digest32([4; 32]), binding, closed, None)
            .is_err());
        owner.complete("a", op, binding, b"receipt").unwrap();
        assert!(owner.complete("a", op, binding, b"second").is_err());
    }
    let mut reopened = SqliteDispatchJournal::open(&path).unwrap();
    assert!(
        matches!(reopened.reserve_payment("a",op,binding,closed,None).unwrap(),Reservation::Replay(r) if r==b"receipt")
    );
    assert!(reopened
        .reserve_payment("a", op, Digest32([9; 32]), closed, None)
        .is_err());
    assert!(reopened
        .reserve_payment("b", op, binding, closed, None)
        .is_err());
    let uncertain = Digest32([5; 32]);
    assert!(matches!(
        reopened.reserve("a", uncertain, binding).unwrap(),
        Reservation::Acquired
    ));
    drop(reopened);
    let mut reopened = SqliteDispatchJournal::open(&path).unwrap();
    assert!(matches!(
        reopened.reserve("a", uncertain, binding).unwrap(),
        Reservation::Uncertain
    ));
    assert!(reopened
        .complete("a", uncertain, binding, b"invented")
        .is_err());
    drop(reopened);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn combined_payment_mandate_and_nonce_consumption_is_atomic() {
    let path = std::env::temp_dir().join(format!(
        "arkhe-broker-combined-{}.sqlite",
        uuid::Uuid::new_v4()
    ));
    let op1 = Digest32([11; 32]);
    let op2 = Digest32([12; 32]);
    let op3 = Digest32([13; 32]);
    let binding = Digest32([21; 32]);
    let closed1 = Digest32([31; 32]);
    let closed2 = Digest32([32; 32]);
    let nonce1 = Digest32([41; 32]);
    let nonce2 = Digest32([42; 32]);

    let mut journal = SqliteDispatchJournal::open(&path).unwrap();
    assert!(matches!(
        journal
            .reserve_payment("agent-1", op1, binding, closed1, Some(nonce1))
            .unwrap(),
        Reservation::Acquired
    ));
    journal.complete("agent-1", op1, binding, b"ok-1").unwrap();

    // Exact retry replays cached receipt when both closed_mandate and nonce match.
    assert!(matches!(
        journal
            .reserve_payment("agent-1", op1, binding, closed1, Some(nonce1))
            .unwrap(),
        Reservation::Replay(r) if r == b"ok-1"
    ));

    // Reusing the same nonce with a different mandate and operation fails closed and rolls back.
    assert!(journal
        .reserve_payment("agent-1", op2, binding, closed2, Some(nonce1))
        .is_err());

    // Because the failed transaction rolled back, closed2 is still unconsumed and succeeds with a fresh nonce.
    assert!(matches!(
        journal
            .reserve_payment("agent-1", op2, binding, closed2, Some(nonce2))
            .unwrap(),
        Reservation::Acquired
    ));
    journal.complete("agent-1", op2, binding, b"ok-2").unwrap();

    // Reusing closed1 with a fresh nonce fails closed.
    assert!(journal
        .reserve_payment("agent-1", op3, binding, closed1, Some(Digest32([43; 32])))
        .is_err());

    drop(journal);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn independent_connections_cannot_reserve_the_same_slot_twice() {
    let path = std::env::temp_dir().join(format!("arkhe-broker-{}.sqlite", uuid::Uuid::new_v4()));
    drop(SqliteDispatchJournal::open(&path).unwrap());
    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = (0..2)
        .map(|_| {
            let path = path.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let mut journal = SqliteDispatchJournal::open(&path).unwrap();
                barrier.wait();
                matches!(
                    journal
                        .reserve_payment(
                            "a",
                            Digest32([1; 32]),
                            Digest32([2; 32]),
                            Digest32([3; 32]),
                            None
                        )
                        .unwrap(),
                    Reservation::Acquired
                )
            })
        })
        .collect();
    assert_eq!(
        handles
            .into_iter()
            .map(|h| usize::from(h.join().unwrap()))
            .sum::<usize>(),
        1
    );
    std::fs::remove_file(path).unwrap();
}

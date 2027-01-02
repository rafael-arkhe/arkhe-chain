use arkhe_workers::{
    derive_operation_id, DeterministicWorkerQueue, JobState, WorkerQueueError, DEFAULT_MAX_ATTEMPTS,
};

#[test]
fn enforces_idempotent_enqueue_crash_recovery_and_three_attempt_dlq() {
    let op_id = derive_operation_id("wormgraph-outbox", "anchor", "rekor", "req-001")
        .expect("deve derivar OperationId");
    let mut queue = DeterministicWorkerQueue::new(DEFAULT_MAX_ATTEMPTS);

    queue
        .enqueue(&op_id, b"payload-canonico")
        .expect("primeiro enqueue");
    // Replay idempotente com mesmos bytes é aceito; bytes divergentes falham fechado.
    queue
        .enqueue(&op_id, b"payload-canonico")
        .expect("replay idempotente");
    assert_eq!(
        queue.enqueue(&op_id, b"adulterado"),
        Err(WorkerQueueError::ConflictingReplay {
            operation_id: op_id.clone()
        })
    );

    // Tentativa 1: worker sofre crash e lease expira -> recuperado na tentativa 2
    let lease1 = queue
        .acquire_lease("worker-a", 1_000, 500)
        .unwrap()
        .expect("lease 1");
    assert_eq!(lease1.attempt, 1);

    // Tentativa 2 após expiração (t = 1600): falha explícita
    let lease2 = queue
        .acquire_lease("worker-b", 1_600, 500)
        .unwrap()
        .expect("lease 2 após crash recovery");
    assert_eq!(lease2.attempt, 2);
    // Worker antigo (lease1) não consegue completar
    assert_eq!(
        queue.complete(&lease1, 1_700),
        Err(WorkerQueueError::LeaseMismatch)
    );
    assert_eq!(
        queue.fail_attempt(&lease2, "timeout upstream").unwrap(),
        JobState::Queued
    );

    // Tentativa 3: nova falha move para DeadLettered (DLQ de 3 tentativas)
    let lease3 = queue
        .acquire_lease("worker-c", 2_000, 500)
        .unwrap()
        .expect("lease 3");
    assert_eq!(lease3.attempt, 3);
    assert_eq!(
        queue.fail_attempt(&lease3, "falha permanente").unwrap(),
        JobState::DeadLettered
    );
    assert!(queue
        .acquire_lease("worker-c", 2_500, 500)
        .unwrap()
        .is_none());
}

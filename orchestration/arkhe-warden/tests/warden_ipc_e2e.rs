use arkhe_warden::{
    current_effective_uid, decode_warden_line, serve_unix_socket, verify_process_isolation,
    AuthorityRole, CheckGrantRequest, GrantCheckDecision, GrantDenyReason, InitialWardenMode,
    KillHookOutcomeV42, OutcomeOrigin, SqliteWardenStore, UnixSocketWardenClient, WardenClient,
    WardenCommand, WardenEngine, WardenError, WardenPeerCredentials, WardenPeerPolicy,
    WardenService, ZombieBoundConfig, ZombieBoundMonitor, CODE_INVALID_REQUEST,
    CODE_NON_OPERATOR_AUTHORITY_REQUIRED, CODE_OPERATOR_REQUIRED, CODE_UNAUTHORIZED_PEER_UID,
    CODE_WORKER_CANNOT_REPORT_UNKNOWN, MAX_WARDEN_IPC_LINE_BYTES,
};
use rusqlite::Connection;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::watch;

async fn wait_for_socket(path: &Path) {
    for _ in 0..100 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "socket do Warden não ficou disponível em {}",
        path.display()
    );
}

#[tokio::test]
async fn sqlite_wal_append_only_triggers_and_reset_preserves_revoked_grants() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("warden.sqlite");

    // 1. Abertura conservadora (open_halted) falha fechado em W1 até reset (W4).
    let mut store = SqliteWardenStore::open_halted(&db_path).unwrap();
    let req = CheckGrantRequest {
        grant_id: "grant-alpha-01".into(),
        principal: "agent-prod".into(),
        action: "publish".into(),
        scope: "prod-api".into(),
        now_unix: 1_700_000_000,
    };
    let decision = store.check_grant(&req).unwrap();
    assert!(matches!(
        decision,
        GrantCheckDecision::Deny {
            reason: GrantDenyReason::WardenHalted,
            ..
        }
    ));

    // 2. W2: revogação irreversível em revoked_grants.
    let revoked = store
        .revoke_grant(
            "grant-alpha-01",
            "agent-prod",
            "comprometimento_detectado",
            "os-uid:1001:pid:42",
            1_700_000_010,
        )
        .unwrap();
    assert_eq!(revoked.grant_id, "grant-alpha-01");
    assert_eq!(revoked.revoked_by, "os-uid:1001:pid:42");
    assert!(store.is_grant_revoked("grant-alpha-01").unwrap());

    // Idempotência de W2 não dispara UPDATE e preserva registro original.
    let revoked_again = store
        .revoke_grant(
            "grant-alpha-01",
            "agent-prod",
            "outra_razao",
            "os-uid:9999:pid:99",
            1_700_000_020,
        )
        .unwrap();
    assert_eq!(revoked_again, revoked);

    // 3. W4 (R-I40): reset com AuthorityRole::Operator falha fechado e mantém halt ativo.
    let op_reset_err = store
        .reset_with_authority(
            "os-uid:1001:pid:42",
            AuthorityRole::Operator,
            "operador_tentando_reset",
            1_700_000_025,
        )
        .unwrap_err();
    assert!(matches!(
        op_reset_err,
        WardenError::NonOperatorAuthorityRequired {
            role: Some(AuthorityRole::Operator)
        }
    ));
    assert!(store.status().unwrap().halted);

    // W4: reset supervisionado por autoridade não-operador (SafetyOfficer) limpa halt,
    // persiste o papel da autoridade e PRESERVA revoked_grants.
    let state_after_reset = store
        .reset_with_authority(
            "os-uid:1001:pid:42",
            AuthorityRole::SafetyOfficer,
            "safety_officer_validou_retomada",
            1_700_000_030,
        )
        .unwrap();
    assert!(!state_after_reset.halted);
    assert_eq!(state_after_reset.revoked_grants_count, 1);
    assert_eq!(
        state_after_reset.last_reset_authority_role,
        Some(AuthorityRole::SafetyOfficer)
    );

    // 3b. W4 (R-I37, R-I38, R-I39): persiste todos os 7 outcomes v4.2 e rejeita Worker + Unknown.
    let zombie_monitor = ZombieBoundMonitor::new(ZombieBoundConfig::new(400, 100, 50));
    assert!(zombie_monitor.check_age(550).is_ok());
    assert!(matches!(
        zombie_monitor.check_age(551),
        Err(WardenError::ZombieBoundExceeded {
            age_ms: 551,
            bound_ms: 550
        })
    ));

    let v42_outcomes = [
        (KillHookOutcomeV42::Committed, OutcomeOrigin::Worker),
        (KillHookOutcomeV42::Aborted, OutcomeOrigin::Worker),
        (KillHookOutcomeV42::Partial, OutcomeOrigin::Worker),
        (KillHookOutcomeV42::Undone, OutcomeOrigin::Worker),
        (KillHookOutcomeV42::UndoFailed, OutcomeOrigin::Worker),
        (KillHookOutcomeV42::Indeterminate, OutcomeOrigin::Worker),
        (KillHookOutcomeV42::Unknown, OutcomeOrigin::Warden),
    ];
    for (idx, (outcome, origin)) in v42_outcomes.into_iter().enumerate() {
        let rec = store
            .record_outcome(
                "ord-wal-v42",
                "tool:payments.transfer",
                outcome,
                origin,
                "persistencia_wal_v42",
                "os-uid:1001:pid:42",
                1_700_000_040 + idx as i64,
            )
            .unwrap();
        assert_eq!(rec.outcome, outcome);
        assert_eq!(rec.origin, origin);
    }
    let worker_unknown_err = store
        .record_outcome(
            "ord-wal-v42",
            "tool:payments.transfer",
            KillHookOutcomeV42::Unknown,
            OutcomeOrigin::Worker,
            "tentativa_worker_unknown",
            "os-uid:1001:pid:42",
            1_700_000_050,
        )
        .unwrap_err();
    assert!(matches!(
        worker_unknown_err,
        WardenError::WorkerCannotReportUnknown
    ));
    assert_eq!(store.list_outcomes("ord-wal-v42").unwrap().len(), 7);

    // Concessão revogada continua permanentemente negada após reset!
    let denied = store.check_grant(&req).unwrap();
    assert!(matches!(
        denied,
        GrantCheckDecision::Deny {
            reason: GrantDenyReason::GrantRevoked,
            ..
        }
    ));

    // Concessão não revogada passa após reset.
    let other_req = CheckGrantRequest {
        grant_id: "grant-beta-02".into(),
        ..req.clone()
    };
    assert!(store.check_grant(&other_req).unwrap().is_allowed());
    drop(store);

    // 4. Triggers SQLite bloqueiam UPDATE e DELETE diretos em revoked_grants e warden_audit_log.
    let raw = Connection::open(&db_path).unwrap();
    let del_err = raw
        .execute(
            "DELETE FROM revoked_grants WHERE grant_id = 'grant-alpha-01'",
            [],
        )
        .unwrap_err();
    assert!(
        del_err
            .to_string()
            .contains("revoked_grants is append-only"),
        "DELETE em revoked_grants deve ser bloqueado por trigger: {del_err}"
    );
    let upd_err = raw
        .execute(
            "UPDATE revoked_grants SET reason = 'tampered' WHERE grant_id = 'grant-alpha-01'",
            [],
        )
        .unwrap_err();
    assert!(
        upd_err
            .to_string()
            .contains("revoked_grants is append-only"),
        "UPDATE em revoked_grants deve ser bloqueado por trigger: {upd_err}"
    );
    let audit_del_err = raw.execute("DELETE FROM warden_audit_log", []).unwrap_err();
    assert!(
        audit_del_err
            .to_string()
            .contains("warden_audit_log is append-only"),
        "DELETE em warden_audit_log deve ser bloqueado por trigger: {audit_del_err}"
    );
    let outcome_del_err = raw
        .execute("DELETE FROM kill_hook_outcomes", [])
        .unwrap_err();
    assert!(
        outcome_del_err
            .to_string()
            .contains("kill_hook_outcomes is append-only"),
        "DELETE em kill_hook_outcomes deve ser bloqueado por trigger: {outcome_del_err}"
    );
    let outcome_check_err = raw
        .execute(
            "INSERT INTO kill_hook_outcomes
             (order_id, target_address, outcome, origin, detail, recorded_at_unix, epoch)
             VALUES ('ord-sql-bypass', 'tool:x', 'UNKNOWN', 'WORKER', 'bypass', 1, 99)",
            [],
        )
        .unwrap_err();
    assert!(
        outcome_check_err.to_string().contains("CHECK constraint"),
        "SQLite CHECK deve bloquear Worker+Unknown direto no banco: {outcome_check_err}"
    );
    drop(raw);

    // 5. Reabertura pós-restart preserva revoked_grants, outcomes v4.2 e papel da autoridade.
    let mut reopened = SqliteWardenStore::open_halted(&db_path).unwrap();
    assert!(reopened.is_grant_revoked("grant-alpha-01").unwrap());
    assert_eq!(
        reopened.status().unwrap().last_reset_authority_role,
        Some(AuthorityRole::SafetyOfficer)
    );
    assert_eq!(reopened.list_outcomes("ord-wal-v42").unwrap().len(), 7);
    let still_denied = reopened.check_grant(&req).unwrap();
    assert!(matches!(
        still_denied,
        GrantCheckDecision::Deny {
            reason: GrantDenyReason::GrantRevoked,
            ..
        }
    ));
}

#[tokio::test]
async fn unix_socket_peercred_enforces_roles_permissions_and_protocol_hardening() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("warden-ipc.sqlite");
    let sock_path = dir.path().join("warden.sock");
    let uid = current_effective_uid().unwrap();

    // Verifica isolamento de UID do processo (não-root + expected_uid).
    assert_eq!(verify_process_isolation(Some(uid), true).unwrap(), uid);
    assert!(matches!(
        verify_process_isolation(Some(uid.saturating_add(1)), true),
        Err(WardenError::ProcessIsolation(_))
    ));

    // Configura o UID atual apenas como Client (não Operator) para testar bloqueio de W4 (reset).
    let client_only_policy = WardenPeerPolicy::new(vec![uid], vec![uid.saturating_add(1)], None)
        .expect("política válida");
    let engine = Arc::new(
        WardenEngine::open_with_mode(&db_path, client_only_policy, InitialWardenMode::Open)
            .unwrap(),
    );

    let (tx, rx) = watch::channel(false);
    let sock_clone = sock_path.clone();
    let server = tokio::spawn(async move { serve_unix_socket(&sock_clone, engine, rx).await });
    wait_for_socket(&sock_path).await;

    // Socket Unix deve estar estritamente restrito a 0o600.
    let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "socket do Warden deve ter permissão 0o600");

    let client = UnixSocketWardenClient::new(sock_path.clone(), Duration::from_secs(2));

    // W1 permitido inicialmente.
    let req = CheckGrantRequest {
        grant_id: "grant-ipc-1".into(),
        principal: "agent-prod".into(),
        action: "publish".into(),
        scope: "prod-api".into(),
        now_unix: 1_700_000_100,
    };
    assert!(client.check_grant(&req).await.unwrap().is_allowed());

    // W3 (halt) permitido para Client.
    let halted = client.engage_halt("incidente_ipc").await.unwrap();
    assert!(halted.halted);
    assert!(halted.updated_by.starts_with(&format!("os-uid:{uid}:pid:")));

    // W4 (reset) NEGADO para Client (exige papel Operator via SO_PEERCRED).
    let reset_err = client
        .reset("tentativa_broker_comprometido")
        .await
        .unwrap_err();
    assert!(
        matches!(reset_err, WardenError::OperatorRoleRequired { uid: u } if u == uid),
        "W4 deve rejeitar UID sem papel Operator: {reset_err:?}"
    );

    // Hardening de protocolo: campo desconhecido e comando inexistente 'unrevoke' falham fechado.
    let mut raw_stream = UnixStream::connect(&sock_path).await.unwrap();
    raw_stream
        .write_all(b"{\"command\":\"unrevoke\",\"grant_id\":\"grant-ipc-1\"}\n")
        .await
        .unwrap();
    let mut reader = BufReader::new(raw_stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let resp: arkhe_warden::WardenResponse = decode_warden_line(&line).unwrap();
    assert!(!resp.ok);
    assert_eq!(resp.code, CODE_INVALID_REQUEST);

    // Chave JSON duplicada falha fechado.
    let mut raw_stream = UnixStream::connect(&sock_path).await.unwrap();
    raw_stream
        .write_all(b"{\"command\":\"status\",\"command\":\"health\"}\n")
        .await
        .unwrap();
    let mut reader = BufReader::new(raw_stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let resp: arkhe_warden::WardenResponse = decode_warden_line(&line).unwrap();
    assert!(!resp.ok);
    assert_eq!(resp.code, CODE_INVALID_REQUEST);

    // Frame acima de MAX_WARDEN_IPC_LINE_BYTES falha fechado.
    let oversized = format!(
        "{{\"command\":\"engage_halt\",\"reason\":\"{}\"}}\n",
        "A".repeat(MAX_WARDEN_IPC_LINE_BYTES + 64)
    );
    let mut raw_stream = UnixStream::connect(&sock_path).await.unwrap();
    raw_stream.write_all(oversized.as_bytes()).await.unwrap();
    let mut reader = BufReader::new(raw_stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let resp: arkhe_warden::WardenResponse = decode_warden_line(&line).unwrap();
    assert!(!resp.ok);
    assert_eq!(resp.code, CODE_INVALID_REQUEST);

    // Peer UID não autorizado é rejeitado diretamente pelo motor.
    let foreign_peer = WardenPeerCredentials {
        uid: uid.saturating_add(99),
        gid: uid.saturating_add(99),
        pid: Some(12345),
    };
    let policy2 = WardenPeerPolicy::new(vec![uid], vec![uid.saturating_add(1)], None).unwrap();
    let engine2 = WardenEngine::open_with_mode(&db_path, policy2, InitialWardenMode::Open).unwrap();
    let resp_unauth = engine2
        .handle_line(
            foreign_peer,
            &serde_json::to_string(&WardenCommand::Status {}).unwrap(),
        )
        .await;
    assert!(!resp_unauth.ok);
    assert_eq!(resp_unauth.code, CODE_UNAUTHORIZED_PEER_UID);

    let client_peer = WardenPeerCredentials {
        uid,
        gid: uid,
        pid: Some(12345),
    };
    let resp_op_req = engine2
        .handle_line(
            client_peer,
            &serde_json::to_string(&WardenCommand::Reset {
                reason: "spoof".into(),
                authority_role: None,
            })
            .unwrap(),
        )
        .await;
    assert!(!resp_op_req.ok);
    assert_eq!(resp_op_req.code, CODE_OPERATOR_REQUIRED);

    // Garante que WardenService::check_grant exige autorização via SO_PEERCRED.
    assert!(matches!(
        engine2.status(foreign_peer).await,
        Err(WardenError::UnauthorizedPeerUid { .. })
    ));

    // Garante que RecordOutcome rejeita Worker + Unknown (R-I39) e aceita Warden + Unknown via IPC.
    let rec_ok = client
        .record_outcome(
            "ord-ipc-v42",
            "tool:payments.transfer",
            KillHookOutcomeV42::Unknown,
            OutcomeOrigin::Warden,
            "timeout_zombie_ipc",
        )
        .await
        .unwrap();
    assert_eq!(rec_ok.outcome, KillHookOutcomeV42::Unknown);
    assert_eq!(rec_ok.origin, OutcomeOrigin::Warden);

    let rec_worker_err = client
        .record_outcome(
            "ord-ipc-v42",
            "tool:payments.transfer",
            KillHookOutcomeV42::Unknown,
            OutcomeOrigin::Worker,
            "worker_forjando_unknown",
        )
        .await
        .unwrap_err();
    assert!(matches!(
        rec_worker_err,
        WardenError::WorkerCannotReportUnknown
    ));

    // Garante que Reset com AuthorityRole::Operator é rejeitado mesmo para UID autorizado (R-I40).
    let op_peer = WardenPeerCredentials {
        uid: uid.saturating_add(1),
        gid: uid.saturating_add(1),
        pid: Some(12345),
    };
    let resp_non_op = engine2
        .handle_line(
            op_peer,
            &serde_json::to_string(&WardenCommand::Reset {
                reason: "operator_denied".into(),
                authority_role: Some(AuthorityRole::Operator),
            })
            .unwrap(),
        )
        .await;
    assert!(!resp_non_op.ok);
    assert_eq!(resp_non_op.code, CODE_NON_OPERATOR_AUTHORITY_REQUIRED);

    let resp_worker_unknown = engine2
        .handle_line(
            client_peer,
            &serde_json::to_string(&WardenCommand::RecordOutcome {
                order_id: "ord-ipc-2".into(),
                target_address: "tool:x".into(),
                outcome: KillHookOutcomeV42::Unknown,
                origin: OutcomeOrigin::Worker,
                detail: "forged".into(),
            })
            .unwrap(),
        )
        .await;
    assert!(!resp_worker_unknown.ok);
    assert_eq!(resp_worker_unknown.code, CODE_WORKER_CANNOT_REPORT_UNKNOWN);

    let _ = tx.send(true);
    server.await.unwrap().unwrap();
}

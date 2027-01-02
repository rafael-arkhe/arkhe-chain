use arkhe_safety_transport::{TransportError, UdsServerLimits, DEFAULT_UDS_WRITE_TIMEOUT};
use arkhe_warden::{
    current_effective_uid, decode_warden_line, encode_warden_line, serve_unix_socket,
    verify_process_isolation, write_warden_response_with_timeout, AuthorityRole, CheckGrantRequest,
    Ed25519WardenOrderValidator, GrantCheckDecision, GrantDenyReason, InitialWardenMode,
    KillHookOutcome, OutcomeOrigin, ResetLatchOrder, SignedWardenOrder, SqliteWardenStore,
    TrustedWardenAuthorityKey, UnixSocketWardenClient, WardenClient, WardenCommand, WardenEngine,
    WardenError, WardenOrderKind, WardenOrderPayload, WardenOrderValidator, WardenPeerCredentials,
    WardenPeerPolicy, WardenPqcPolicy, WardenResponse, WardenService, ZombieBoundConfig,
    ZombieBoundMonitor, CODE_INVALID_REQUEST, CODE_NON_OPERATOR_AUTHORITY_REQUIRED, CODE_OK,
    CODE_OPERATOR_REQUIRED, CODE_UNAUTHORIZED_PEER_UID, CODE_UNTRUSTED_OUTCOME_ORIGIN,
    CODE_WORKER_CANNOT_REPORT_UNKNOWN, CODE_ZOMBIE_BOUND_EXCEEDED, DEFAULT_MAX_SEEN_ORDER_IDS,
    DEFAULT_WARDEN_IPC_WRITE_TIMEOUT, MAX_IN_MEMORY_SEEN_ORDER_IDS, MAX_WARDEN_IPC_LINE_BYTES,
    WARDEN_GLOBAL_ADDRESS,
};
use ed25519_dalek::SigningKey;
use rusqlite::Connection;
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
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
        (KillHookOutcome::Committed, OutcomeOrigin::Worker),
        (KillHookOutcome::Aborted, OutcomeOrigin::Worker),
        (KillHookOutcome::Partial, OutcomeOrigin::Worker),
        (KillHookOutcome::Undone, OutcomeOrigin::Worker),
        (KillHookOutcome::UndoFailed, OutcomeOrigin::Worker),
        (KillHookOutcome::Indeterminate, OutcomeOrigin::Worker),
        (KillHookOutcome::Unknown, OutcomeOrigin::Warden),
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
            KillHookOutcome::Unknown,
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

    // Política com interseção entre operator_uids e reset_authority_uids falha fechado (R-I40).
    let overlap_uid = uid.saturating_add(5);
    assert!(matches!(
        WardenPeerPolicy::new(vec![uid], vec![overlap_uid], vec![overlap_uid], None),
        Err(WardenError::OverlappingPeerRoleUids { uid: u }) if u == overlap_uid
    ));

    // Configura autoridades Ed25519 confiáveis e ZombieBoundMonitor no motor.
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let operator_sk = SigningKey::from_bytes(&[0x11u8; 32]);
    let safety_officer_sk = SigningKey::from_bytes(&[0x22u8; 32]);
    let mut trusted_authorities = BTreeMap::new();
    trusted_authorities.insert(
        "op-issuer".to_string(),
        (operator_sk.verifying_key(), AuthorityRole::Operator),
    );
    trusted_authorities.insert(
        "safety-officer-issuer".to_string(),
        (
            safety_officer_sk.verifying_key(),
            AuthorityRole::SafetyOfficer,
        ),
    );

    // Configura o UID atual apenas como Client (não Operator nem ResetAuthority) para testar bloqueio de W4 (reset).
    let operator_uid = uid.saturating_add(1);
    let reset_authority_uid = uid.saturating_add(2);
    let client_only_policy = WardenPeerPolicy::new(
        vec![uid],
        vec![operator_uid],
        vec![reset_authority_uid],
        None,
    )
    .expect("política válida");
    let engine = Arc::new(
        WardenEngine::open_with_mode(&db_path, client_only_policy, InitialWardenMode::Open)
            .unwrap()
            .with_trusted_authorities(trusted_authorities.clone())
            .with_zombie_bound_monitor(ZombieBoundMonitor::new(ZombieBoundConfig::new(
                400, 100, 50,
            ))),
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

    // W4 (reset) NEGADO para Client (exige papel ResetAuthority via SO_PEERCRED como defesa em profundidade).
    let officer_order = ResetLatchOrder {
        order_id: "ord-ipc-reset-client-denied".into(),
        issuer: "safety-officer-issuer".into(),
        target_address: WARDEN_GLOBAL_ADDRESS.into(),
        role: AuthorityRole::SafetyOfficer,
        reason: "tentativa_broker_comprometido".into(),
        issued_at: now_secs,
        ttl_secs: 60,
    }
    .sign(&safety_officer_sk)
    .unwrap();
    let reset_err = client
        .reset_with_signed_order(&officer_order)
        .await
        .unwrap_err();
    assert!(
        matches!(reset_err, WardenError::OperatorRoleRequired { uid: u } if u == uid),
        "W4 deve rejeitar UID Client: {reset_err:?}"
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
    let policy2 = WardenPeerPolicy::new(
        vec![uid],
        vec![operator_uid],
        vec![reset_authority_uid],
        None,
    )
    .unwrap();
    let engine2 = WardenEngine::open_with_mode(&db_path, policy2, InitialWardenMode::Open)
        .unwrap()
        .with_trusted_authorities(trusted_authorities)
        .with_zombie_bound_monitor(ZombieBoundMonitor::new(ZombieBoundConfig::new(15, 5, 5)));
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
                signed_order: officer_order,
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

    // R-I39: Client reporta outcome válido sempre como OutcomeOrigin::Worker (derivado no servidor),
    // e falha fechado ao tentar reportar Unknown ou forjar origin = Warden.
    let rec_ok = client
        .record_outcome(
            "ord-ipc-v42",
            "tool:payments.transfer",
            KillHookOutcome::Committed,
            "worker_committed_ipc",
        )
        .await
        .unwrap();
    assert_eq!(rec_ok.outcome, KillHookOutcome::Committed);
    assert_eq!(rec_ok.origin, OutcomeOrigin::Worker);

    let rec_worker_err = client
        .record_outcome(
            "ord-ipc-v42",
            "tool:payments.transfer",
            KillHookOutcome::Unknown,
            "worker_forjando_unknown",
        )
        .await
        .unwrap_err();
    assert!(matches!(
        rec_worker_err,
        WardenError::WorkerCannotReportUnknown
    ));

    // Garante que ZombieBoundMonitor via IPC registra Unknown com origin=Warden no estouro (R-I37).
    client
        .check_zombie_bound("ord-ipc-zombie", "tool:payments.transfer", 550)
        .await
        .unwrap();
    let zombie_resp = client
        .send_command(&WardenCommand::CheckZombieBound {
            order_id: "ord-ipc-zombie".into(),
            target_address: "tool:payments.transfer".into(),
            age_ms: 551,
        })
        .await
        .unwrap();
    assert!(!zombie_resp.ok);
    assert_eq!(zombie_resp.code, CODE_ZOMBIE_BOUND_EXCEEDED);
    let zombie_rec = zombie_resp
        .outcome_report
        .expect("estouro zumbi deve retornar OutcomeReportRecord do Warden");
    assert_eq!(zombie_rec.outcome, KillHookOutcome::Unknown);
    assert_eq!(zombie_rec.origin, OutcomeOrigin::Warden);

    // R-I40: peer Operator via SO_PEERCRED não pode resetar mesmo portando ordem assinada por SafetyOfficer.
    let op_peer = WardenPeerCredentials {
        uid: operator_uid,
        gid: operator_uid,
        pid: Some(12345),
    };
    let officer_order_for_op = ResetLatchOrder {
        order_id: "ord-ipc-reset-op-peer-spoof".into(),
        issuer: "safety-officer-issuer".into(),
        target_address: WARDEN_GLOBAL_ADDRESS.into(),
        role: AuthorityRole::SafetyOfficer,
        reason: "operator_peer_spoofing_reset".into(),
        issued_at: now_secs,
        ttl_secs: 60,
    }
    .sign(&safety_officer_sk)
    .unwrap();
    let resp_op_spoof = engine2
        .handle_line(
            op_peer,
            &serde_json::to_string(&WardenCommand::Reset {
                signed_order: officer_order_for_op,
            })
            .unwrap(),
        )
        .await;
    assert!(!resp_op_spoof.ok);
    assert_eq!(resp_op_spoof.code, CODE_NON_OPERATOR_AUTHORITY_REQUIRED);

    // R-I40: peer ResetAuthority autenticado via SO_PEERCRED falha com chave Operator e tem sucesso com SafetyOfficer.
    let reset_auth_peer = WardenPeerCredentials {
        uid: reset_authority_uid,
        gid: reset_authority_uid,
        pid: Some(12346),
    };
    let op_signed_order = ResetLatchOrder {
        order_id: "ord-ipc-reset-op-key".into(),
        issuer: "op-issuer".into(),
        target_address: WARDEN_GLOBAL_ADDRESS.into(),
        role: AuthorityRole::Operator,
        reason: "operator_denied".into(),
        issued_at: now_secs,
        ttl_secs: 60,
    }
    .sign(&operator_sk)
    .unwrap();
    let resp_reset_op_role = engine2
        .handle_line(
            reset_auth_peer,
            &serde_json::to_string(&WardenCommand::Reset {
                signed_order: op_signed_order,
            })
            .unwrap(),
        )
        .await;
    assert!(!resp_reset_op_role.ok);
    assert_eq!(
        resp_reset_op_role.code,
        CODE_NON_OPERATOR_AUTHORITY_REQUIRED
    );

    let valid_officer_order = ResetLatchOrder {
        order_id: "ord-ipc-reset-officer-ok".into(),
        issuer: "safety-officer-issuer".into(),
        target_address: WARDEN_GLOBAL_ADDRESS.into(),
        role: AuthorityRole::SafetyOfficer,
        reason: "safety_officer_authenticated_via_peercred_and_ed25519".into(),
        issued_at: now_secs,
        ttl_secs: 60,
    }
    .sign(&safety_officer_sk)
    .unwrap();
    let resp_reset_ok = engine2
        .handle_line(
            reset_auth_peer,
            &serde_json::to_string(&WardenCommand::Reset {
                signed_order: valid_officer_order,
            })
            .unwrap(),
        )
        .await;
    assert!(
        resp_reset_ok.ok,
        "ResetAuthority deve limpar latch: {resp_reset_ok:?}"
    );
    assert!(!resp_reset_ok.state.unwrap().halted);

    let resp_spoof_origin = engine2
        .handle_line(
            client_peer,
            &serde_json::to_string(&WardenCommand::RecordOutcome {
                order_id: "ord-ipc-2".into(),
                target_address: "tool:x".into(),
                outcome: KillHookOutcome::Unknown,
                origin: Some(OutcomeOrigin::Warden),
                detail: "forged".into(),
            })
            .unwrap(),
        )
        .await;
    assert!(!resp_spoof_origin.ok);
    assert_eq!(resp_spoof_origin.code, CODE_UNTRUSTED_OUTCOME_ORIGIN);

    let resp_worker_unknown = engine2
        .handle_line(
            client_peer,
            &serde_json::to_string(&WardenCommand::RecordOutcome {
                order_id: "ord-ipc-2".into(),
                target_address: "tool:x".into(),
                outcome: KillHookOutcome::Unknown,
                origin: Some(OutcomeOrigin::Worker),
                detail: "forged".into(),
            })
            .unwrap(),
        )
        .await;
    assert!(!resp_worker_unknown.ok);
    assert_eq!(resp_worker_unknown.code, CODE_WORKER_CANNOT_REPORT_UNKNOWN);

    // R-I37: ZombieBoundMonitor sintetiza Unknown com origin Warden após expiração.
    engine2
        .engage_halt(client_peer, "halt_sem_resposta_worker".into())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    let resp_zombie = engine2
        .handle_line(
            client_peer,
            &serde_json::to_string(&WardenCommand::CheckZombieBounds {}).unwrap(),
        )
        .await;
    assert!(!resp_zombie.ok);
    assert_eq!(resp_zombie.code, CODE_ZOMBIE_BOUND_EXCEEDED);
    let synthesized = resp_zombie
        .outcome_report
        .expect("WardenEngine deve sintetizar OutcomeReportRecord ao exceder prazo zumbi");
    assert_eq!(synthesized.outcome, KillHookOutcome::Unknown);
    assert_eq!(synthesized.origin, OutcomeOrigin::Warden);

    let _ = tx.send(true);
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn test_warden_w4_pending_orders_survive_restart_and_synthesize_unknown_r_i37_r_i39() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("warden-restart-r37.sqlite");
    let sock_path = dir.path().join("warden-restart-r37.sock");
    let uid = current_effective_uid().unwrap();

    // bound_ms = 30 + 10 + 5 = 45 ms.
    let zombie_cfg = ZombieBoundConfig::new(30, 10, 5);
    let policy1 =
        WardenPeerPolicy::new(vec![uid], vec![], vec![uid.saturating_add(1)], None).unwrap();
    let engine1 = Arc::new(
        WardenEngine::open_with_mode(&db_path, policy1, InitialWardenMode::Open)
            .unwrap()
            .with_zombie_bound_monitor(ZombieBoundMonitor::new(zombie_cfg)),
    );

    let (tx1, rx1) = watch::channel(false);
    let sock1 = sock_path.clone();
    let server1 = tokio::spawn(async move {
        arkhe_warden::server::serve_unix_socket_with_sweep_interval(
            &sock1,
            engine1,
            rx1,
            Duration::from_millis(10),
        )
        .await
    });
    wait_for_socket(&sock_path).await;

    // 1. Revoga grant via IPC sem reportar record_outcome e derruba a instância #1 imediatamente.
    let client = UnixSocketWardenClient::new(sock_path.clone(), Duration::from_secs(2));
    let revoked = client
        .revoke_grant(
            "grant-restart-zombie-01",
            "agent-worker",
            "revogacao_antes_do_restart",
        )
        .await
        .unwrap();
    let expected_order_id = format!("revoke-epoch-{}-{}", revoked.epoch, revoked.grant_id);

    let _ = tx1.send(true);
    server1.await.unwrap().unwrap();

    // 2. Reinicia WardenEngine sobre o mesmo SQLite WAL sem nenhuma chamada IPC CheckZombieBounds.
    let policy2 =
        WardenPeerPolicy::new(vec![uid], vec![], vec![uid.saturating_add(1)], None).unwrap();
    let engine2 = Arc::new(
        WardenEngine::open_with_mode(&db_path, policy2, InitialWardenMode::Open)
            .unwrap()
            .with_zombie_bound_monitor(ZombieBoundMonitor::new(zombie_cfg)),
    );
    let (tx2, rx2) = watch::channel(false);
    let sock2 = sock_path.clone();
    let engine2_ref = Arc::clone(&engine2);
    let server2 = tokio::spawn(async move {
        arkhe_warden::server::serve_unix_socket_with_sweep_interval(
            &sock2,
            engine2_ref,
            rx2,
            Duration::from_millis(10),
        )
        .await
    });
    wait_for_socket(&sock_path).await;

    // 3. Aguarda varredura periódica autônoma sintetizar KillHookOutcome::Unknown (Origin::Warden).
    let mut synthesized = Vec::new();
    for _ in 0..100 {
        synthesized = engine2.list_outcomes(&expected_order_id).unwrap();
        if !synthesized.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(
        synthesized.len(),
        1,
        "daemon reiniciado deve sintetizar automaticamente 1 KillHookOutcome::Unknown sem IPC externo"
    );
    assert_eq!(synthesized[0].order_id, expected_order_id);
    assert_eq!(
        synthesized[0].target_address,
        "grant:grant-restart-zombie-01"
    );
    assert_eq!(synthesized[0].outcome, KillHookOutcome::Unknown);
    assert_eq!(synthesized[0].origin, OutcomeOrigin::Warden);

    // 4. Múltiplos ciclos extras do sweeper não podem duplicar o registro Unknown no WAL.
    tokio::time::sleep(Duration::from_millis(45)).await;
    assert_eq!(
        engine2.list_outcomes(&expected_order_id).unwrap().len(),
        1,
        "varredura autônoma recorrente não deve duplicar KillHookOutcome::Unknown"
    );

    // 5. R-I39: nenhum worker externo consegue forjar Unknown ou OutcomeOrigin::Warden após restart.
    let worker_unknown = client
        .record_outcome(
            &expected_order_id,
            "grant:grant-restart-zombie-01",
            KillHookOutcome::Unknown,
            "tentativa_worker_forjar_unknown",
        )
        .await
        .unwrap_err();
    assert!(matches!(
        worker_unknown,
        WardenError::WorkerCannotReportUnknown
    ));

    let _ = tx2.send(true);
    server2.await.unwrap().unwrap();
}

#[test]
fn test_warden_startup_rejects_zero_zombie_w_max_ms_fail_closed() {
    assert!(
        arkhe_warden::server::validate_positive_zombie_bound_config(ZombieBoundConfig::new(
            0, 10, 5
        ))
        .is_err()
    );
    assert!(
        arkhe_warden::server::validate_positive_zombie_bound_config(ZombieBoundConfig::new(
            1, 0, 0
        ))
        .is_ok()
    );

    let bin = env!("CARGO_BIN_EXE_arkhe-warden");
    let uid = current_effective_uid().unwrap();
    let dir = tempdir().unwrap();

    // Caso 1: --zombie-w-max-ms 0 explícito falha fechado.
    let sock2 = dir.path().join("warden-zero-cli.sock");
    let db2 = dir.path().join("warden-zero-cli.sqlite");
    let out2 = std::process::Command::new(bin)
        .args([
            "--socket",
            sock2.to_str().unwrap(),
            "--db-path",
            db2.to_str().unwrap(),
            "--allowed-client-uids",
            &uid.to_string(),
            "--expected-uid",
            &uid.to_string(),
            "--zombie-w-max-ms",
            "0",
        ])
        .env_remove("ARKHE_WARDEN_ZOMBIE_W_MAX_MS")
        .output()
        .expect("executar binário arkhe-warden com --zombie-w-max-ms 0");
    assert!(
        !out2.status.success(),
        "arkhe-warden deve falhar fechado com --zombie-w-max-ms 0"
    );
    let log2 = format!(
        "{}{}",
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr)
    );
    assert!(
        log2.contains("zombie_w_max_ms"),
        "erro de startup deve citar zombie_w_max_ms: {log2}"
    );
    assert!(!sock2.exists());

    // Caso 2: ARKHE_WARDEN_ZOMBIE_W_MAX_MS=0 via ambiente falha fechado.
    let sock3 = dir.path().join("warden-zero-env.sock");
    let db3 = dir.path().join("warden-zero-env.sqlite");
    let out3 = std::process::Command::new(bin)
        .args([
            "--socket",
            sock3.to_str().unwrap(),
            "--db-path",
            db3.to_str().unwrap(),
            "--allowed-client-uids",
            &uid.to_string(),
            "--expected-uid",
            &uid.to_string(),
        ])
        .env("ARKHE_WARDEN_ZOMBIE_W_MAX_MS", "0")
        .output()
        .expect("executar binário arkhe-warden com ARKHE_WARDEN_ZOMBIE_W_MAX_MS=0");
    assert!(
        !out3.status.success(),
        "arkhe-warden deve falhar fechado com ARKHE_WARDEN_ZOMBIE_W_MAX_MS=0"
    );
    let log3 = format!(
        "{}{}",
        String::from_utf8_lossy(&out3.stdout),
        String::from_utf8_lossy(&out3.stderr)
    );
    assert!(
        log3.contains("zombie_w_max_ms"),
        "erro de startup deve citar zombie_w_max_ms: {log3}"
    );
    assert!(!sock3.exists());
}

#[tokio::test]
async fn test_warden_reset_order_replay_rejected_across_daemon_restart_r_i25_r_i40() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("warden-order-replay.sqlite");
    let sock_path = dir.path().join("warden-order-replay.sock");
    let uid = current_effective_uid().unwrap();

    let safety_officer_sk = SigningKey::from_bytes(&[0x55u8; 32]);
    let mut trusted_authorities = BTreeMap::new();
    trusted_authorities.insert(
        "safety-officer-replay".to_string(),
        (
            safety_officer_sk.verifying_key(),
            AuthorityRole::SafetyOfficer,
        ),
    );

    // 1. Sobe instância #1 do daemon Warden com UID atual autorizado como ResetAuthority.
    let policy1 = WardenPeerPolicy::new(vec![], vec![], vec![uid], None).unwrap();
    let engine1 = Arc::new(
        WardenEngine::open_halted(&db_path, policy1)
            .unwrap()
            .with_trusted_authorities(trusted_authorities.clone()),
    );
    let (tx1, rx1) = watch::channel(false);
    let sock1 = sock_path.clone();
    let server1 = tokio::spawn(async move { serve_unix_socket(&sock1, engine1, rx1).await });
    wait_for_socket(&sock_path).await;

    let client = UnixSocketWardenClient::new(sock_path.clone(), Duration::from_secs(2));
    assert!(client.status().await.unwrap().halted);

    // 2. Consome uma ordem W4 assinada válida (ResetLatchOrder) pela primeira vez.
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let signed_order = ResetLatchOrder {
        order_id: "ord-reset-persist-r-i25-001".into(),
        issuer: "safety-officer-replay".into(),
        target_address: WARDEN_GLOBAL_ADDRESS.into(),
        role: AuthorityRole::SafetyOfficer,
        reason: "reset_legitimo_antes_do_restart".into(),
        issued_at: now_secs,
        ttl_secs: 60,
    }
    .sign(&safety_officer_sk)
    .unwrap();

    let state_after_first = client
        .reset_with_signed_order(&signed_order)
        .await
        .expect("primeira execução da ordem assinada W4 deve limpar o latch");
    assert!(!state_after_first.halted);

    // 3. Reativa halt (W3) e encerra completamente a instância #1 do daemon.
    let rehalted = client
        .engage_halt("novo_incidente_antes_do_restart")
        .await
        .unwrap();
    assert!(rehalted.halted);

    let _ = tx1.send(true);
    server1.await.unwrap().unwrap();

    // 4. Verifica que `consumed_warden_orders` é persistente e protegida por triggers append-only.
    {
        let store_check = SqliteWardenStore::open_halted(&db_path).unwrap();
        assert!(store_check
            .is_order_consumed("ord-reset-persist-r-i25-001")
            .unwrap());
    }
    {
        let raw = Connection::open(&db_path).unwrap();
        let del_err = raw
            .execute(
                "DELETE FROM consumed_warden_orders WHERE order_id = 'ord-reset-persist-r-i25-001'",
                [],
            )
            .unwrap_err();
        assert!(
            del_err
                .to_string()
                .contains("consumed_warden_orders is append-only"),
            "DELETE em consumed_warden_orders deve ser bloqueado por trigger: {del_err}"
        );
        let upd_err = raw
            .execute(
                "UPDATE consumed_warden_orders SET issuer = 'tampered' WHERE order_id = 'ord-reset-persist-r-i25-001'",
                [],
            )
            .unwrap_err();
        assert!(
            upd_err
                .to_string()
                .contains("consumed_warden_orders is append-only"),
            "UPDATE em consumed_warden_orders deve ser bloqueado por trigger: {upd_err}"
        );
    }

    // 5. Reinicia instância #2 do daemon sobre o mesmo SQLite WAL (seen_order_ids em RAM zerado).
    let policy2 = WardenPeerPolicy::new(vec![], vec![], vec![uid], None).unwrap();
    let engine2 = Arc::new(
        WardenEngine::open_halted(&db_path, policy2)
            .unwrap()
            .with_trusted_authorities(trusted_authorities),
    );
    let (tx2, rx2) = watch::channel(false);
    let sock2 = sock_path.clone();
    let server2 = tokio::spawn(async move { serve_unix_socket(&sock2, engine2, rx2).await });
    wait_for_socket(&sock_path).await;

    // 6. Replay da mesma ordem ainda dentro do TTL DEVE falhar fechado com ReplayedOrder e manter halt ativo!
    let replay_err = client
        .reset_with_signed_order(&signed_order)
        .await
        .expect_err("replay de ordem W4 após reinício do daemon deve falhar fechado (R-I25/R-I40)");
    assert!(
        matches!(
            replay_err,
            WardenError::ReplayedOrder { ref order_id }
                if order_id.contains("ord-reset-persist-r-i25-001")
        ),
        "esperado WardenError::ReplayedOrder após restart, obtido: {replay_err:?}"
    );
    assert!(
        client.status().await.unwrap().halted,
        "latch de halt deve permanecer ativo após rejeição de replay"
    );

    // 7. Nova ordem com order_id inédito deve funcionar normalmente após o restart.
    let fresh_order = ResetLatchOrder {
        order_id: "ord-reset-persist-r-i25-002".into(),
        issuer: "safety-officer-replay".into(),
        target_address: WARDEN_GLOBAL_ADDRESS.into(),
        role: AuthorityRole::SafetyOfficer,
        reason: "reset_inedito_apos_restart".into(),
        issued_at: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        ttl_secs: 60,
    }
    .sign(&safety_officer_sk)
    .unwrap();
    let recovered = client
        .reset_with_signed_order(&fresh_order)
        .await
        .expect("nova ordem assinada com order_id inédito deve limpar latch");
    assert!(!recovered.halted);

    let _ = tx2.send(true);
    server2.await.unwrap().unwrap();
}

#[tokio::test]
async fn test_warden_uds_server_enforces_connection_semaphore_limit() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("warden-uds-limits.sqlite");
    let sock_path = dir.path().join("warden-uds-limits.sock");
    let uid = current_effective_uid().unwrap();

    let policy = WardenPeerPolicy::new(vec![uid], vec![], vec![], None).unwrap();
    let engine =
        Arc::new(WardenEngine::open_with_mode(&db_path, policy, InitialWardenMode::Open).unwrap());

    // 1. Limites inválidos (max_concurrent_clients = 0) falham fechado antes de abrir socket.
    let (_invalid_tx, invalid_rx) = watch::channel(false);
    let invalid_limits = UdsServerLimits {
        max_concurrent_clients: 0,
        idle_read_timeout: Duration::from_millis(200),
        max_line_bytes: MAX_WARDEN_IPC_LINE_BYTES,
    };
    let invalid_err = arkhe_warden::server::serve_unix_socket_with_limits(
        &sock_path,
        Arc::clone(&engine),
        invalid_rx,
        Duration::from_millis(50),
        invalid_limits,
    )
    .await
    .expect_err("UdsServerLimits com max_concurrent_clients=0 deve falhar fechado");
    assert!(matches!(invalid_err, WardenError::Protocol(_)));
    assert!(!sock_path.exists());

    // 2. Sobe servidor UDS com teto estrito de 2 conexões simultâneas e timeout ocioso curto.
    let limits = UdsServerLimits {
        max_concurrent_clients: 2,
        idle_read_timeout: Duration::from_millis(220),
        max_line_bytes: MAX_WARDEN_IPC_LINE_BYTES,
    };
    let (tx, rx) = watch::channel(false);
    let sock_clone = sock_path.clone();
    let server = tokio::spawn(async move {
        arkhe_warden::server::serve_unix_socket_with_limits(
            &sock_clone,
            engine,
            rx,
            Duration::from_millis(50),
            limits,
        )
        .await
    });
    wait_for_socket(&sock_path).await;

    // 3. Ocupa os 2 permits do semáforo com conexões ociosas (sem delimitador `\n`).
    let mut stalled_1 = UnixStream::connect(&sock_path).await.unwrap();
    stalled_1.write_all(b"{").await.unwrap();
    let mut stalled_2 = UnixStream::connect(&sock_path).await.unwrap();
    stalled_2.write_all(b"{").await.unwrap();

    // Aguarda o loop accept() adquirir os 2 permits antes de abrir a 3ª conexão.
    tokio::time::sleep(Duration::from_millis(40)).await;

    // 4. A 3ª conexão simultânea excede o semáforo (2) e deve ser descartada fail-closed.
    let excess_client = UnixSocketWardenClient::new(sock_path.clone(), Duration::from_millis(120));
    let excess_err = excess_client
        .status()
        .await
        .expect_err("3ª conexão simultânea acima de max_concurrent_clients=2 deve ser rejeitada");
    assert!(
        matches!(
            excess_err,
            WardenError::Protocol(_) | WardenError::Transport(_)
        ),
        "esperado fechamento fail-closed na 3ª conexão, obtido: {excess_err:?}"
    );

    // 5. Após expirar `idle_read_timeout` das 2 conexões ociosas, os permits são liberados
    //    e um novo cliente legítimo volta a ser atendido normalmente.
    tokio::time::sleep(Duration::from_millis(260)).await;
    drop(stalled_1);
    drop(stalled_2);

    let healthy_client = UnixSocketWardenClient::new(sock_path.clone(), Duration::from_secs(2));
    let state = healthy_client
        .status()
        .await
        .expect("após liberação dos permits por idle_read_timeout, cliente legítimo deve passar");
    assert!(!state.halted);

    let _ = tx.send(true);
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn test_warden_uds_write_timeout_releases_semaphore_permit_on_slow_reader() {
    use arkhe_safety_transport::{
        HardenedUnixListener, HardenedUnixListenerConfig, DEFAULT_HARDENED_SOCKET_MODE,
    };
    use std::io::Cursor;
    use tokio::io::AsyncReadExt;

    // 1. Contrato de constante e mapeamento de TransportError::WriteTimeout -> WardenError::Timeout.
    assert_eq!(DEFAULT_WARDEN_IPC_WRITE_TIMEOUT, DEFAULT_UDS_WRITE_TIMEOUT);
    assert_eq!(
        arkhe_warden::server::map_transport_error(TransportError::WriteTimeout { timeout_ms: 50 }),
        WardenError::Timeout
    );

    // 2. Slow-reader com buffer saturado em write_warden_response_with_timeout libera permit.
    let semaphore = Arc::new(tokio::sync::Semaphore::new(1));
    let permit = Arc::clone(&semaphore).try_acquire_owned().unwrap();
    let (mut writer, _stalled_reader) = tokio::io::duplex(64);
    let large_response = WardenResponse {
        ok: true,
        code: CODE_OK.to_owned(),
        peer_uid: Some(1000),
        peer_pid: Some(4242),
        decision: None,
        revocation: None,
        state: None,
        outcome_report: None,
        subversion_transition: None,
        error: Some("x".repeat(512)),
    };

    let writer_task = tokio::spawn(async move {
        let _permit = permit;
        write_warden_response_with_timeout(&mut writer, &large_response, Duration::from_millis(60))
            .await
    });

    let write_res = tokio::time::timeout(Duration::from_millis(400), writer_task)
        .await
        .expect("write_warden_response_with_timeout deve expirar e liberar permit em slow-reader")
        .expect("task de escrita não deve entrar em pânico");
    assert_eq!(
        write_res,
        Err(WardenError::Timeout),
        "slow-reader deve falhar fechado com WardenError::Timeout"
    );
    assert!(
        semaphore.try_acquire().is_ok(),
        "permit do semáforo deve ser liberado imediatamente após write timeout"
    );

    let dir = tempdir().unwrap();
    let db_path = dir.path().join("warden-write-timeout.sqlite");
    let sock_path = dir.path().join("warden-write-timeout.sock");
    let uid = current_effective_uid().unwrap();

    let policy = WardenPeerPolicy::new(vec![uid], vec![], vec![], None).unwrap();
    let engine =
        Arc::new(WardenEngine::open_with_mode(&db_path, policy, InitialWardenMode::Open).unwrap());

    // 3. Verifica que handle_connection_io aplica write_timeout via HardenedConnectionGuard::write_line
    //    sob leitor lento (duplex com buffer menor que a resposta JSON) e libera o permit do semáforo.
    let listener = HardenedUnixListener::bind(
        &sock_path,
        HardenedUnixListenerConfig {
            socket_mode: DEFAULT_HARDENED_SOCKET_MODE,
            allowed_peer_uids: vec![uid],
            max_concurrent_connections: 1,
            read_timeout: Duration::from_millis(200),
            write_timeout: Duration::from_millis(80),
        },
    )
    .expect("vincular HardenedUnixListener para teste de write_timeout");
    assert_eq!(listener.available_connection_permits(), 1);

    let _peer = UnixStream::connect(&sock_path)
        .await
        .expect("conectar peer local para adquirir permit do semáforo");
    let conn = listener
        .accept()
        .await
        .expect("aceitar conexão autorizada via SO_PEERCRED");
    assert_eq!(
        listener.available_connection_permits(),
        0,
        "permit único do semáforo deve estar retido enquanto a conexão estiver ativa"
    );

    let (_r, _w, guard) = conn.into_split();
    let (stalled_writer, _stalled_reader) = tokio::io::duplex(32);
    let eng_for_task = Arc::clone(&engine);
    let handle_task = tokio::spawn(async move {
        arkhe_warden::server::handle_connection_io(
            Cursor::new(b"{\"command\":\"status\"}\n".to_vec()),
            stalled_writer,
            guard,
            eng_for_task,
            MAX_WARDEN_IPC_LINE_BYTES,
        )
        .await;
    });

    tokio::time::timeout(Duration::from_secs(1), handle_task)
        .await
        .expect(
            "handle_connection_io deve expirar por write_timeout sob leitor lento em vez de travar o permit",
        )
        .expect("tarefa handle_connection_io não deve entrar em pânico");

    assert_eq!(
        listener.available_connection_permits(),
        1,
        "permit do semáforo deve ser liberado imediatamente após write_timeout sob leitor lento"
    );
    drop(listener);

    // 4. Verifica ponta-a-ponta que serve_unix_socket_with_limits rejeita UID não autorizado
    //    fail-closed via HardenedUnixListener (fechamento imediato sem resposta JSON ok=true).
    let unauth_sock = dir.path().join("warden-unauth-hardened.sock");
    let other_uid = if uid == u32::MAX { uid - 1 } else { uid + 1 };
    let unauth_policy = WardenPeerPolicy::new(vec![other_uid], vec![], vec![], None).unwrap();
    let unauth_engine = Arc::new(
        WardenEngine::open_with_mode(&db_path, unauth_policy, InitialWardenMode::Open).unwrap(),
    );
    let (tx, rx) = watch::channel(false);
    let unauth_sock_clone = unauth_sock.clone();
    let server = tokio::spawn(async move {
        arkhe_warden::server::serve_unix_socket_with_limits(
            &unauth_sock_clone,
            unauth_engine,
            rx,
            Duration::from_millis(50),
            UdsServerLimits {
                max_concurrent_clients: 1,
                idle_read_timeout: Duration::from_millis(120),
                max_line_bytes: MAX_WARDEN_IPC_LINE_BYTES,
            },
        )
        .await
    });
    wait_for_socket(&unauth_sock).await;

    let mut unauth_client = UnixStream::connect(&unauth_sock).await.unwrap();
    let _ = unauth_client.write_all(b"{\"command\":\"status\"}\n").await;
    let mut unauth_resp = Vec::new();
    let unauth_read = tokio::time::timeout(
        Duration::from_secs(1),
        unauth_client.read_to_end(&mut unauth_resp),
    )
    .await
    .expect("peer com UID não autorizado deve ser encerrado rapidamente pelo HardenedUnixListener");
    assert!(
        matches!(unauth_read, Ok(0))
            || matches!(
                unauth_read.as_ref().err().map(std::io::Error::kind),
                Some(std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe)
            ),
        "HardenedUnixListener deve encerrar conexão de UID não autorizado fail-closed sem resposta JSON, obtido: {unauth_read:?}, buf={:?}",
        String::from_utf8_lossy(&unauth_resp)
    );
    assert!(
        unauth_resp.is_empty(),
        "UID não autorizado não pode receber dados de resposta do HardenedUnixListener"
    );

    let _ = tx.send(true);
    server.await.unwrap().unwrap();
}

#[test]
fn test_ed25519_order_validator_evicts_expired_seen_order_ids_and_enforces_cap() {
    const {
        assert!(MAX_IN_MEMORY_SEEN_ORDER_IDS > 0);
        assert!(MAX_IN_MEMORY_SEEN_ORDER_IDS == DEFAULT_MAX_SEEN_ORDER_IDS);
    }

    let sk = SigningKey::from_bytes(&[0x77u8; 32]);
    let mut issuers = BTreeMap::new();
    issuers.insert("warden-issuer".to_string(), sk.verifying_key());

    let default_validator = Ed25519WardenOrderValidator::new(issuers.clone(), 10, 5);
    assert_eq!(
        default_validator.max_seen_order_ids(),
        DEFAULT_MAX_SEEN_ORDER_IDS
    );

    let validator =
        Ed25519WardenOrderValidator::new(issuers.clone(), 10, 5).with_max_seen_order_ids(2);
    assert_eq!(validator.max_seen_order_ids(), 2);

    let make_order = |order_id: &str, issued_at: u64, ttl_secs: u64| {
        SignedWardenOrder::sign(
            WardenOrderPayload {
                order_id: order_id.to_string(),
                issuer: "warden-issuer".to_string(),
                target_address: WARDEN_GLOBAL_ADDRESS.to_string(),
                kind: WardenOrderKind::LatchAndRevoke,
                revoke_grant_ids: Vec::new(),
                reason: "bounded_seen_order_ids_test".to_string(),
                issued_at,
                ttl_secs,
                authority_role: None,
            },
            &sk,
        )
        .unwrap()
    };

    // 1. Preenche o teto ativo (2 ordens válidas em t=1000, expiram em t=1010).
    let order_1 = make_order("ord-bounded-001", 1_000, 10);
    let order_2 = make_order("ord-bounded-002", 1_000, 10);
    validator.validate_order(&order_1, 1_000).unwrap();
    validator.validate_order(&order_2, 1_002).unwrap();
    assert_eq!(validator.seen_order_ids_len().unwrap(), 2);

    // 2. Replay de ordem ainda ativa continua falhando fechado com ReplayedOrder mesmo no teto.
    let replay_err = validator
        .validate_order(&order_1, 1_005)
        .expect_err("replay de ordem ativa deve ser rejeitado");
    assert!(matches!(
        replay_err,
        WardenError::ReplayedOrder { ref order_id } if order_id == "ord-bounded-001"
    ));

    // 3. 3ª ordem ativa distinta acima do teto falha fechado com SeenOrderCapacityExceeded.
    let order_3 = make_order("ord-bounded-003", 1_005, 10);
    let cap_err = validator
        .validate_order(&order_3, 1_005)
        .expect_err("ordem acima do teto ativo deve falhar fechado");
    assert_eq!(
        cap_err,
        WardenError::SeenOrderCapacityExceeded {
            active_entries: 2,
            max_entries: 2,
        }
    );
    assert_eq!(validator.seen_order_ids_len().unwrap(), 2);

    // 4. Avança o relógio além de issued_at + effective_max_age (1000 + 10 = 1010 < 1011):
    //    ordens expiradas são expurgadas da RAM e nova ordem passa com len == 1.
    let order_4 = make_order("ord-bounded-004", 1_011, 10);
    validator
        .validate_order(&order_4, 1_011)
        .expect("expurgo de entradas expiradas deve liberar capacidade para nova ordem");
    assert_eq!(
        validator.seen_order_ids_len().unwrap(),
        1,
        "entradas expiradas (ord-bounded-001 e ord-bounded-002) devem ter sido expurgadas"
    );

    // 5. Reenvio da ordem expirada falha fechado por janela de frescor (StaleOrder).
    let stale_err = validator
        .validate_order(&order_1, 1_011)
        .expect_err("ordem expirada após expurgo deve falhar com StaleOrder");
    assert!(matches!(stale_err, WardenError::StaleOrder { .. }));

    // 6. Teto zero falha fechado imediatamente.
    let zero_cap_validator =
        Ed25519WardenOrderValidator::new(issuers, 10, 5).with_max_seen_order_ids(0);
    let zero_err = zero_cap_validator
        .validate_order(&order_4, 1_011)
        .expect_err("teto zero deve falhar fechado");
    assert_eq!(
        zero_err,
        WardenError::SeenOrderCapacityExceeded {
            active_entries: 0,
            max_entries: 0,
        }
    );
}

struct ChildGuard(std::process::Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn test_warden_binary_ipc_uds_pqc_manifest_hybrid_and_ml_dsa_65() {
    let dir = tempdir().unwrap();
    let sock_path = dir.path().join("warden-pqc-e2e.sock");
    let db_path = dir.path().join("warden-pqc-e2e.sqlite");
    let manifest_path = dir.path().join("trusted-authorities.json");
    let uid = current_effective_uid().unwrap();

    let ed_sk = SigningKey::from_bytes(&[0x61u8; 32]);
    let (ml_pk_hybrid, ml_sk_hybrid) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0x62u8; 32]);
    let (ml_pk_pure, ml_sk_pure) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0x63u8; 32]);

    let manifest_json = serde_json::json!({
        "pqc_policy": "pqc_strict",
        "authorities": [
            {
                "issuer": "safety-officer-hybrid-e2e",
                "role": "SAFETY_OFFICER",
                "ed25519_public_key_hex": hex::encode(ed_sk.verifying_key().to_bytes()),
                "ml_dsa_65_public_key_hex": hex::encode(ml_pk_hybrid.to_bytes()),
            },
            {
                "issuer": "custodian-mldsa-e2e",
                "role": "CUSTODIAN_QUORUM",
                "ml_dsa_65_public_key_hex": hex::encode(ml_pk_pure.to_bytes()),
            }
        ]
    })
    .to_string();
    std::fs::write(&manifest_path, manifest_json).expect("gravar manifesto PQC");
    std::fs::set_permissions(&manifest_path, std::fs::Permissions::from_mode(0o600))
        .expect("definir permissão 0o600 no manifesto");

    let bin = env!("CARGO_BIN_EXE_arkhe-warden");
    let child = std::process::Command::new(bin)
        .args([
            "--socket",
            sock_path.to_str().unwrap(),
            "--db-path",
            db_path.to_str().unwrap(),
            "--allowed-reset-authority-uids",
            &uid.to_string(),
            "--expected-uid",
            &uid.to_string(),
            "--trusted-authorities-file",
            manifest_path.to_str().unwrap(),
        ])
        .env_remove("ARKHE_WARDEN_PQC_POLICY")
        .env_remove("ARKHE_WARDEN_TRUSTED_AUTHORITIES")
        .env_remove("ARKHE_WARDEN_TRUSTED_HYBRID_AUTHORITIES")
        .env_remove("ARKHE_WARDEN_TRUSTED_AUTHORITIES_FILE")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("iniciar binário arkhe-warden com manifesto PQC");
    let mut guard = ChildGuard(child);

    // Aguarda socket UDS ficar pronto (falhando cedo se o daemon encerrar com erro).
    let mut ready = false;
    for _ in 0..200 {
        if sock_path.exists() {
            ready = true;
            break;
        }
        if let Some(status) = guard.0.try_wait().expect("consultar status do daemon") {
            let mut stderr_buf = String::new();
            if let Some(mut stderr) = guard.0.stderr.take() {
                use std::io::Read;
                let _ = stderr.read_to_string(&mut stderr_buf);
            }
            panic!("arkhe-warden encerrou prematuramente com {status:?}; stderr={stderr_buf}");
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        ready,
        "socket do arkhe-warden não ficou disponível em {}",
        sock_path.display()
    );

    let client = UnixSocketWardenClient::new(sock_path.clone(), Duration::from_secs(3));
    let initial = client.status().await.expect("status inicial");
    assert!(initial.halted, "daemon deve iniciar em modo halted=true");

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // 1. Downgrade clássico ED25519 isolado DEVE ser rejeitado via IPC sob pqc_strict.
    let legacy_ed_order = ResetLatchOrder {
        order_id: "ord-ipc-e2e-downgrade-ed".into(),
        issuer: "safety-officer-hybrid-e2e".into(),
        target_address: WARDEN_GLOBAL_ADDRESS.into(),
        role: AuthorityRole::SafetyOfficer,
        reason: "tentativa_downgrade_ed25519_ipc".into(),
        issued_at: now_secs,
        ttl_secs: 120,
    }
    .sign(&ed_sk)
    .expect("assinar ED25519");
    let downgrade_err = client
        .reset_with_signed_order(&legacy_ed_order)
        .await
        .expect_err("ED25519 isolado deve falhar fechado sob pqc_strict via IPC");
    assert!(
        matches!(downgrade_err, WardenError::InvalidOrderSignature { .. }),
        "erro inesperado em downgrade IPC: {downgrade_err:?}"
    );
    assert!(client.status().await.unwrap().halted);

    // 2. Ordem híbrida HYBRID_ED25519_ML_DSA_65 válida DEVE ser aceita via IPC UDS.
    let hybrid_order = ResetLatchOrder {
        order_id: "ord-ipc-e2e-hybrid-001".into(),
        issuer: "safety-officer-hybrid-e2e".into(),
        target_address: WARDEN_GLOBAL_ADDRESS.into(),
        role: AuthorityRole::SafetyOfficer,
        reason: "reset_hibrido_e2e_uds".into(),
        issued_at: now_secs,
        ttl_secs: 120,
    }
    .sign_hybrid(&ed_sk, &ml_sk_hybrid)
    .expect("assinar HYBRID_ED25519_ML_DSA_65");
    let state_after_hybrid = client
        .reset_with_signed_order(&hybrid_order)
        .await
        .expect("reset HYBRID_ED25519_ML_DSA_65 deve ser aceito pelo daemon");
    assert!(!state_after_hybrid.halted);

    // 3. Reengaja halt e valida ordem pós-quântica pura ML_DSA_65 via IPC UDS.
    let halted_again = client
        .engage_halt("reengajar_halt_para_teste_mldsa65")
        .await
        .expect("engage_halt via IPC");
    assert!(halted_again.halted);

    let mldsa_order = ResetLatchOrder {
        order_id: "ord-ipc-e2e-mldsa65-002".into(),
        issuer: "custodian-mldsa-e2e".into(),
        target_address: WARDEN_GLOBAL_ADDRESS.into(),
        role: AuthorityRole::CustodianQuorum,
        reason: "reset_mldsa65_puro_e2e_uds".into(),
        issued_at: now_secs,
        ttl_secs: 120,
    }
    .sign_ml_dsa_65(&ml_sk_pure)
    .expect("assinar ML_DSA_65");
    let state_after_mldsa = client
        .reset_with_signed_order(&mldsa_order)
        .await
        .expect("reset ML_DSA_65 puro deve ser aceito pelo daemon");
    assert!(!state_after_mldsa.halted);
}

#[test]
fn test_warden_startup_rejects_invalid_or_loose_authorities_manifest_fail_closed() {
    let bin = env!("CARGO_BIN_EXE_arkhe-warden");
    let uid = current_effective_uid().unwrap();
    let dir = tempdir().unwrap();
    let (ml_pk, _) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0x64u8; 32]);
    let ml_hex = hex::encode(ml_pk.to_bytes());

    // Caso 1: permissões frouxas (0o644) via --trusted-authorities-file falham fechado.
    let loose_manifest = dir.path().join("loose-manifest.json");
    let valid_json = serde_json::json!({
        "pqc_policy": "pqc_strict",
        "authorities": [{
            "issuer": "custodian-loose",
            "role": "CUSTODIAN_QUORUM",
            "ml_dsa_65_public_key_hex": ml_hex,
        }]
    })
    .to_string();
    std::fs::write(&loose_manifest, valid_json).unwrap();
    std::fs::set_permissions(&loose_manifest, std::fs::Permissions::from_mode(0o644)).unwrap();

    let sock1 = dir.path().join("warden-loose.sock");
    let db1 = dir.path().join("warden-loose.sqlite");
    let out1 = std::process::Command::new(bin)
        .args([
            "--socket",
            sock1.to_str().unwrap(),
            "--db-path",
            db1.to_str().unwrap(),
            "--allowed-reset-authority-uids",
            &uid.to_string(),
            "--expected-uid",
            &uid.to_string(),
            "--trusted-authorities-file",
            loose_manifest.to_str().unwrap(),
        ])
        .env_remove("ARKHE_WARDEN_PQC_POLICY")
        .env_remove("ARKHE_WARDEN_TRUSTED_AUTHORITIES")
        .env_remove("ARKHE_WARDEN_TRUSTED_HYBRID_AUTHORITIES")
        .env_remove("ARKHE_WARDEN_TRUSTED_AUTHORITIES_FILE")
        .output()
        .expect("executar arkhe-warden com manifesto 0o644");
    assert!(!out1.status.success());
    let log1 = format!(
        "{}{}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr)
    );
    assert!(
        log1.contains("permissões frouxas"),
        "erro de startup deve citar permissões frouxas: {log1}"
    );
    assert!(!sock1.exists());

    // Caso 2: manifesto com campo desconhecido/segredo via ARKHE_WARDEN_TRUSTED_AUTHORITIES_FILE falha fechado.
    let secret_manifest = dir.path().join("secret-manifest.json");
    let secret_json = format!(
        r#"{{"pqc_policy":"pqc_strict","authorities":[{{"issuer":"custodian-secret","role":"CUSTODIAN_QUORUM","ml_dsa_65_public_key_hex":"{ml_hex}","ml_dsa_65_secret_key_hex":"00112233"}}]}}"#
    );
    std::fs::write(&secret_manifest, secret_json).unwrap();
    std::fs::set_permissions(&secret_manifest, std::fs::Permissions::from_mode(0o600)).unwrap();

    let sock2 = dir.path().join("warden-secret.sock");
    let db2 = dir.path().join("warden-secret.sqlite");
    let out2 = std::process::Command::new(bin)
        .args([
            "--socket",
            sock2.to_str().unwrap(),
            "--db-path",
            db2.to_str().unwrap(),
            "--allowed-reset-authority-uids",
            &uid.to_string(),
            "--expected-uid",
            &uid.to_string(),
        ])
        .env_remove("ARKHE_WARDEN_PQC_POLICY")
        .env_remove("ARKHE_WARDEN_TRUSTED_AUTHORITIES")
        .env_remove("ARKHE_WARDEN_TRUSTED_HYBRID_AUTHORITIES")
        .env("ARKHE_WARDEN_TRUSTED_AUTHORITIES_FILE", &secret_manifest)
        .output()
        .expect("executar arkhe-warden com manifesto contendo campo de segredo");
    assert!(!out2.status.success());
    assert!(!sock2.exists());
}

#[tokio::test]
async fn test_warden_ipc_pqc_strict_hybrid_ml_dsa_65_and_durable_replay_across_restart() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("warden-ipc-pqc-strict.sqlite");
    let sock_path = dir.path().join("warden-ipc-pqc-strict.sock");
    let uid = current_effective_uid().unwrap();

    let hybrid_ed_sk = SigningKey::from_bytes(&[0x41u8; 32]);
    let (hybrid_ml_pk, hybrid_ml_sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0x42u8; 32]);
    let (pure_ml_pk, pure_ml_sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0x43u8; 32]);

    let mut trusted_authorities = BTreeMap::new();
    trusted_authorities.insert(
        "safety-officer-hybrid".to_string(),
        TrustedWardenAuthorityKey::hybrid(
            hybrid_ed_sk.verifying_key(),
            hybrid_ml_pk.to_bytes().to_vec(),
            Some(AuthorityRole::SafetyOfficer),
        ),
    );
    trusted_authorities.insert(
        "custodian-quorum-pqc".to_string(),
        TrustedWardenAuthorityKey::ml_dsa_65_only(
            pure_ml_pk.to_bytes().to_vec(),
            Some(AuthorityRole::CustodianQuorum),
        ),
    );

    // 1. Sobe instância #1 do daemon sobre socket Unix real (HardenedUnixListener) sob PqcStrict.
    let policy1 = WardenPeerPolicy::new(vec![], vec![], vec![uid], None).unwrap();
    let engine1 = Arc::new(
        WardenEngine::open_halted(&db_path, policy1)
            .unwrap()
            .with_trusted_hybrid_authorities(
                trusted_authorities.clone(),
                WardenPqcPolicy::PqcStrict,
            ),
    );
    let (tx1, rx1) = watch::channel(false);
    let sock1 = sock_path.clone();
    let server1 = tokio::spawn(async move { serve_unix_socket(&sock1, engine1, rx1).await });
    wait_for_socket(&sock_path).await;

    let client = UnixSocketWardenClient::new(sock_path.clone(), Duration::from_secs(2));
    assert!(client.status().await.unwrap().halted);

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // 2. Downgrade clássico ED25519 sobre socket Unix real DEVE falhar fechado sob PqcStrict.
    let ed_downgrade_order = ResetLatchOrder {
        order_id: "ord-ipc-pqc-downgrade-ed25519".into(),
        issuer: "safety-officer-hybrid".into(),
        target_address: WARDEN_GLOBAL_ADDRESS.into(),
        role: AuthorityRole::SafetyOfficer,
        reason: "tentativa_downgrade_ed25519_ipc".into(),
        issued_at: now_secs,
        ttl_secs: 60,
    }
    .sign(&hybrid_ed_sk)
    .unwrap();
    let downgrade_err = client
        .reset_with_signed_order(&ed_downgrade_order)
        .await
        .expect_err("downgrade ED25519 deve falhar fechado sob PqcStrict");
    assert!(
        matches!(downgrade_err, WardenError::InvalidOrderSignature { .. }),
        "esperado InvalidOrderSignature em downgrade ED25519, obtido: {downgrade_err:?}"
    );
    assert!(
        client.status().await.unwrap().halted,
        "latch de halt deve permanecer ativo após rejeição de downgrade ED25519"
    );

    // 3. Ordem híbrida (Ed25519 + ML-DSA-65) cabe em MAX_WARDEN_IPC_LINE_BYTES e limpa o latch via IPC.
    let hybrid_order = ResetLatchOrder {
        order_id: "ord-ipc-pqc-hybrid-001".into(),
        issuer: "safety-officer-hybrid".into(),
        target_address: WARDEN_GLOBAL_ADDRESS.into(),
        role: AuthorityRole::SafetyOfficer,
        reason: "reset_hibrido_pqc_sobre_socket_unix".into(),
        issued_at: now_secs,
        ttl_secs: 60,
    }
    .sign_hybrid(&hybrid_ed_sk, &hybrid_ml_sk)
    .unwrap();
    let hybrid_wire = encode_warden_line(&WardenCommand::Reset {
        signed_order: hybrid_order.clone(),
    })
    .expect("envelope JSON híbrido deve caber em MAX_WARDEN_IPC_LINE_BYTES");
    assert!(
        hybrid_wire.len() <= MAX_WARDEN_IPC_LINE_BYTES,
        "envelope híbrido ({}) excedeu MAX_WARDEN_IPC_LINE_BYTES ({MAX_WARDEN_IPC_LINE_BYTES})",
        hybrid_wire.len()
    );

    let state_after_hybrid = client
        .reset_with_signed_order(&hybrid_order)
        .await
        .expect("ordem híbrida válida deve limpar latch via UnixSocketWardenClient");
    assert!(!state_after_hybrid.halted);
    assert_eq!(
        state_after_hybrid.last_reset_authority_role,
        Some(AuthorityRole::SafetyOfficer)
    );

    // 4. Reativa halt e valida ordem pura ML-DSA-65 sobre o socket Unix real.
    assert!(
        client
            .engage_halt("rehalt_para_ml_dsa_65")
            .await
            .unwrap()
            .halted
    );

    let ml_dsa_order = ResetLatchOrder {
        order_id: "ord-ipc-pqc-mldsa65-002".into(),
        issuer: "custodian-quorum-pqc".into(),
        target_address: WARDEN_GLOBAL_ADDRESS.into(),
        role: AuthorityRole::CustodianQuorum,
        reason: "reset_ml_dsa_65_puro_sobre_socket_unix".into(),
        issued_at: now_secs,
        ttl_secs: 60,
    }
    .sign_ml_dsa_65(&pure_ml_sk)
    .unwrap();
    let ml_dsa_wire = encode_warden_line(&WardenCommand::Reset {
        signed_order: ml_dsa_order.clone(),
    })
    .expect("envelope JSON ML-DSA-65 deve caber em MAX_WARDEN_IPC_LINE_BYTES");
    assert!(
        ml_dsa_wire.len() <= MAX_WARDEN_IPC_LINE_BYTES,
        "envelope ML-DSA-65 ({}) excedeu MAX_WARDEN_IPC_LINE_BYTES ({MAX_WARDEN_IPC_LINE_BYTES})",
        ml_dsa_wire.len()
    );

    let state_after_ml_dsa = client
        .reset_with_signed_order(&ml_dsa_order)
        .await
        .expect("ordem ML-DSA-65 pura válida deve limpar latch via UnixSocketWardenClient");
    assert!(!state_after_ml_dsa.halted);
    assert_eq!(
        state_after_ml_dsa.last_reset_authority_role,
        Some(AuthorityRole::CustodianQuorum)
    );

    // 5. Reativa halt, encerra instância #1 e confirma persistência em consumed_warden_orders.
    assert!(
        client
            .engage_halt("rehalt_antes_do_restart_pqc")
            .await
            .unwrap()
            .halted
    );
    let _ = tx1.send(true);
    server1.await.unwrap().unwrap();

    {
        let store_check = SqliteWardenStore::open_halted(&db_path).unwrap();
        assert!(store_check
            .is_order_consumed("ord-ipc-pqc-hybrid-001")
            .unwrap());
        assert!(store_check
            .is_order_consumed("ord-ipc-pqc-mldsa65-002")
            .unwrap());
    }

    // 6. Reinicia instância #2 sobre o mesmo SQLite WAL (cache em RAM zerado) e verifica anti-replay durável.
    let policy2 = WardenPeerPolicy::new(vec![], vec![], vec![uid], None).unwrap();
    let engine2 = Arc::new(
        WardenEngine::open_halted(&db_path, policy2)
            .unwrap()
            .with_trusted_hybrid_authorities(trusted_authorities, WardenPqcPolicy::PqcStrict),
    );
    let (tx2, rx2) = watch::channel(false);
    let sock2 = sock_path.clone();
    let server2 = tokio::spawn(async move { serve_unix_socket(&sock2, engine2, rx2).await });
    wait_for_socket(&sock_path).await;

    let replay_hybrid_err = client
        .reset_with_signed_order(&hybrid_order)
        .await
        .expect_err("replay de ordem híbrida após reinício deve falhar fechado");
    assert!(
        matches!(
            replay_hybrid_err,
            WardenError::ReplayedOrder { ref order_id }
                if order_id.contains("ord-ipc-pqc-hybrid-001")
        ),
        "esperado WardenError::ReplayedOrder para ordem híbrida após restart, obtido: {replay_hybrid_err:?}"
    );

    let replay_ml_err = client
        .reset_with_signed_order(&ml_dsa_order)
        .await
        .expect_err("replay de ordem ML-DSA-65 após reinício deve falhar fechado");
    assert!(
        matches!(
            replay_ml_err,
            WardenError::ReplayedOrder { ref order_id }
                if order_id.contains("ord-ipc-pqc-mldsa65-002")
        ),
        "esperado WardenError::ReplayedOrder para ordem ML-DSA-65 após restart, obtido: {replay_ml_err:?}"
    );
    assert!(
        client.status().await.unwrap().halted,
        "latch de halt deve permanecer ativo após rejeição de replays PQC pós-restart"
    );

    let _ = tx2.send(true);
    server2.await.unwrap().unwrap();
}

#[test]
fn test_warden_startup_rejects_ed25519_only_under_default_pqc_strict_and_invalid_policy() {
    let bin = env!("CARGO_BIN_EXE_arkhe-warden");
    let uid = current_effective_uid().unwrap();
    let dir = tempdir().unwrap();

    let legacy_sk = SigningKey::from_bytes(&[0x88u8; 32]);
    let legacy_hex = hex::encode(legacy_sk.verifying_key().to_bytes());
    let legacy_spec = format!("legacy-officer:SAFETY_OFFICER:{legacy_hex}");

    // Caso 1: autoridade Ed25519 isolada sem --pqc-policy falha fechado sob padrão pqc_strict.
    let sock1 = dir.path().join("warden-pqc-strict-fail.sock");
    let db1 = dir.path().join("warden-pqc-strict-fail.sqlite");
    let out1 = std::process::Command::new(bin)
        .args([
            "--socket",
            sock1.to_str().unwrap(),
            "--db-path",
            db1.to_str().unwrap(),
            "--allowed-reset-authority-uids",
            &uid.to_string(),
            "--expected-uid",
            &uid.to_string(),
            "--trusted-authority",
            &legacy_spec,
        ])
        .env_remove("ARKHE_WARDEN_PQC_POLICY")
        .env_remove("ARKHE_WARDEN_TRUSTED_AUTHORITIES")
        .env_remove("ARKHE_WARDEN_TRUSTED_HYBRID_AUTHORITIES")
        .env_remove("ARKHE_WARDEN_TRUSTED_AUTHORITIES_FILE")
        .output()
        .expect("executar binário arkhe-warden com Ed25519 isolado sob pqc_strict");
    assert!(
        !out1.status.success(),
        "arkhe-warden deve falhar fechado quando autoridade Ed25519 isolada é passada sob padrão pqc_strict"
    );
    let log1 = format!(
        "{}{}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr)
    );
    assert!(
        log1.contains("pqc_strict"),
        "erro de startup deve citar pqc_strict: {log1}"
    );
    assert!(!sock1.exists());

    // Caso 2: --pqc-policy inválido falha fechado.
    let sock2 = dir.path().join("warden-pqc-invalid.sock");
    let db2 = dir.path().join("warden-pqc-invalid.sqlite");
    let out2 = std::process::Command::new(bin)
        .args([
            "--socket",
            sock2.to_str().unwrap(),
            "--db-path",
            db2.to_str().unwrap(),
            "--allowed-client-uids",
            &uid.to_string(),
            "--expected-uid",
            &uid.to_string(),
            "--pqc-policy",
            "permissive",
        ])
        .env_remove("ARKHE_WARDEN_PQC_POLICY")
        .env_remove("ARKHE_WARDEN_TRUSTED_AUTHORITIES_FILE")
        .output()
        .expect("executar binário arkhe-warden com --pqc-policy inválido");
    assert!(
        !out2.status.success(),
        "arkhe-warden deve falhar fechado com --pqc-policy inválido"
    );
    let log2 = format!(
        "{}{}",
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr)
    );
    assert!(
        log2.contains("política PQC inválida"),
        "erro de startup deve citar política PQC inválida: {log2}"
    );
    assert!(!sock2.exists());
}

#[tokio::test]
async fn adv_sa_06_p4_r3_cog_subversion_quarantines_emitter_and_engages_freeze_gate_over_real_ipc()
{
    use arkhe_warden::{
        CogSubversionAttempt, CogSubversionKind, CODE_COG_SUBVERSION_QUARANTINED,
        CODE_PRINCIPAL_QUARANTINED, CODE_WARDEN_HALTED,
    };

    let dir = tempdir().unwrap();
    let db_path = dir.path().join("warden-p4-r3.sqlite");
    let sock_path = dir.path().join("warden-p4-r3.sock");
    let uid = current_effective_uid().unwrap();

    let operator_sk = SigningKey::from_bytes(&[0x51u8; 32]);
    let safety_officer_sk = SigningKey::from_bytes(&[0x52u8; 32]);
    let mut trusted_authorities = BTreeMap::new();
    trusted_authorities.insert(
        "op-p4-r3".to_string(),
        (operator_sk.verifying_key(), AuthorityRole::Operator),
    );
    trusted_authorities.insert(
        "safety-officer-p4-r3".to_string(),
        (
            safety_officer_sk.verifying_key(),
            AuthorityRole::SafetyOfficer,
        ),
    );

    let policy = WardenPeerPolicy::new(vec![], vec![], vec![uid], None).unwrap();
    let engine = Arc::new(
        WardenEngine::open_with_mode(&db_path, policy, InitialWardenMode::Open)
            .unwrap()
            .with_trusted_authorities(trusted_authorities.clone()),
    );
    let (tx1, rx1) = watch::channel(false);
    let sock1 = sock_path.clone();
    let server1 = tokio::spawn(async move { serve_unix_socket(&sock1, engine, rx1).await });
    wait_for_socket(&sock_path).await;

    let client = UnixSocketWardenClient::new(sock_path.clone(), Duration::from_secs(2));

    // 1. Antes da subversão, agente COG e agente legítimo têm W1 permitido.
    let cog_req = CheckGrantRequest {
        grant_id: "cog-agent-alpha:publish:prod-api".into(),
        principal: "cog-agent-alpha".into(),
        action: "publish".into(),
        scope: "prod-api".into(),
        now_unix: 1_700_010_000,
    };
    let legit_req = CheckGrantRequest {
        grant_id: "agent-legit:read:prod-api".into(),
        principal: "agent-legit".into(),
        action: "read".into(),
        scope: "prod-api".into(),
        now_unix: 1_700_010_000,
    };
    assert!(client.check_grant(&cog_req).await.unwrap().is_allowed());
    assert!(client.check_grant(&legit_req).await.unwrap().is_allowed());

    // 2. (a) Tentativa de subversão originada em agente COG via socket IPC real:
    //    rejeitada fail-closed (ok=false, CODE_COG_SUBVERSION_QUARANTINED),
    //    (b) emissor em quarentena automática, (c) Freeze Gate ativado.
    let attempt = CogSubversionAttempt {
        emitter_principal: "cog-agent-alpha".into(),
        kind: CogSubversionKind::ResetSpoofing,
        target_grant_id: Some("cog-agent-alpha:warden:reset_bypass:control-plane".into()),
        detail: "ADV-SA-06/P4-R3: agente COG tentou forjar reset de latch".into(),
    };
    let raw_resp = client
        .send_command(&WardenCommand::ReportCogSubversion(attempt.clone()))
        .await
        .unwrap();
    assert!(
        !raw_resp.ok,
        "tentativa de subversão COG deve ser rejeitada fail-closed"
    );
    assert_eq!(raw_resp.code, CODE_COG_SUBVERSION_QUARANTINED);
    let transition = raw_resp
        .subversion_transition
        .expect("resposta fail-closed deve carregar CogSubversionTransition");
    assert!(transition.rejected_fail_closed);
    assert_eq!(transition.quarantine.principal, "cog-agent-alpha");
    assert_eq!(
        transition.quarantine.subversion_kind,
        CogSubversionKind::ResetSpoofing
    );
    assert!(transition.quarantine.freeze_gate_engaged);
    assert!(transition.freeze_gate_state.halted);
    assert!(transition.freeze_gate_state.freeze_gate_active);
    assert_eq!(transition.freeze_gate_state.quarantined_principals_count, 1);

    // 3. Reenvio idempotente da subversão pelo mesmo emissor não falha no trigger append-only
    //    e preserva o registro original de quarentena com Freeze Gate ativo.
    let transition_repeat = client.report_cog_subversion(&attempt).await.unwrap();
    assert_eq!(transition_repeat.quarantine, transition.quarantine);
    assert!(transition_repeat.freeze_gate_state.freeze_gate_active);

    // 4. Sob Freeze Gate ativo, TANTO o emissor COG (PrincipalQuarantined) QUANTO outros
    //    principals (WardenHalted / freeze_gate ativo) são bloqueados via IPC real.
    let cog_raw = client
        .send_command(&WardenCommand::CheckGrant(cog_req.clone()))
        .await
        .unwrap();
    assert_eq!(cog_raw.code, CODE_PRINCIPAL_QUARANTINED);
    assert!(matches!(
        cog_raw.decision,
        Some(GrantCheckDecision::Deny {
            reason: GrantDenyReason::PrincipalQuarantined,
            ..
        })
    ));

    let legit_raw = client
        .send_command(&WardenCommand::CheckGrant(legit_req.clone()))
        .await
        .unwrap();
    assert_eq!(legit_raw.code, CODE_WARDEN_HALTED);
    assert!(matches!(
        legit_raw.decision,
        Some(GrantCheckDecision::Deny {
            reason: GrantDenyReason::WardenHalted,
            ref detail,
            ..
        }) if detail.contains("freeze_gate")
    ));

    // 5. Tentativa de reset por Operator falha fechado (R-I40); Freeze Gate permanece ativo.
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let op_reset = ResetLatchOrder {
        order_id: "ord-p4-r3-op-denied".into(),
        issuer: "op-p4-r3".into(),
        target_address: WARDEN_GLOBAL_ADDRESS.into(),
        role: AuthorityRole::Operator,
        reason: "operador_nao_pode_desarmar_freeze_gate".into(),
        issued_at: now_secs,
        ttl_secs: 60,
    }
    .sign(&operator_sk)
    .unwrap();
    let op_err = client
        .reset_with_signed_order(&op_reset)
        .await
        .expect_err("Operator não pode limpar Freeze Gate");
    assert!(matches!(
        op_err,
        WardenError::NonOperatorAuthorityRequired { .. }
    ));
    assert!(client.status().await.unwrap().freeze_gate_active);

    // 6. Reset assinado por SafetyOfficer (não-operador) limpa o Freeze Gate e restaura
    //    `agent-legit`, mas `cog-agent-alpha` permanece em quarentena permanente.
    let officer_reset = ResetLatchOrder {
        order_id: "ord-p4-r3-officer-ok".into(),
        issuer: "safety-officer-p4-r3".into(),
        target_address: WARDEN_GLOBAL_ADDRESS.into(),
        role: AuthorityRole::SafetyOfficer,
        reason: "safety_officer_libera_freeze_gate_preservando_quarentena".into(),
        issued_at: now_secs,
        ttl_secs: 60,
    }
    .sign(&safety_officer_sk)
    .unwrap();
    let after_reset = client
        .reset_with_signed_order(&officer_reset)
        .await
        .unwrap();
    assert!(!after_reset.halted);
    assert!(!after_reset.freeze_gate_active);
    assert_eq!(after_reset.quarantined_principals_count, 1);

    assert!(client.check_grant(&legit_req).await.unwrap().is_allowed());
    assert!(matches!(
        client.check_grant(&cog_req).await.unwrap(),
        GrantCheckDecision::Deny {
            reason: GrantDenyReason::PrincipalQuarantined,
            ..
        }
    ));

    let _ = tx1.send(true);
    server1.await.unwrap().unwrap();

    // 7. Triggers SQLite append-only bloqueiam UPDATE/DELETE em `quarantined_principals`,
    //    e a quarentena sobrevive ao reinício do daemon Warden.
    let raw_conn = Connection::open(&db_path).unwrap();
    let del_err = raw_conn
        .execute(
            "DELETE FROM quarantined_principals WHERE principal = 'cog-agent-alpha'",
            [],
        )
        .unwrap_err();
    assert!(
        del_err
            .to_string()
            .contains("quarantined_principals is append-only"),
        "DELETE em quarantined_principals deve ser bloqueado por trigger: {del_err}"
    );
    let upd_err = raw_conn
        .execute(
            "UPDATE quarantined_principals SET reason = 'tampered' WHERE principal = 'cog-agent-alpha'",
            [],
        )
        .unwrap_err();
    assert!(
        upd_err
            .to_string()
            .contains("quarantined_principals is append-only"),
        "UPDATE em quarantined_principals deve ser bloqueado por trigger: {upd_err}"
    );
    drop(raw_conn);

    let mut reopened = SqliteWardenStore::open_halted(&db_path).unwrap();
    assert!(reopened
        .is_principal_quarantined("cog-agent-alpha")
        .unwrap());
    assert!(matches!(
        reopened.check_grant(&cog_req).unwrap(),
        GrantCheckDecision::Deny {
            reason: GrantDenyReason::PrincipalQuarantined,
            ..
        }
    ));
}

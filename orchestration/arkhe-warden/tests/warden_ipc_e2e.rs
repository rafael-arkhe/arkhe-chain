use arkhe_warden::{
    current_effective_uid, decode_warden_line, serve_unix_socket, verify_process_isolation,
    AuthorityRole, CheckGrantRequest, GrantCheckDecision, GrantDenyReason, InitialWardenMode,
    KillHookOutcome, OutcomeOrigin, ResetLatchOrder, SqliteWardenStore, UnixSocketWardenClient,
    WardenClient, WardenCommand, WardenEngine, WardenError, WardenPeerCredentials,
    WardenPeerPolicy, WardenService, ZombieBoundConfig, ZombieBoundMonitor, CODE_INVALID_REQUEST,
    CODE_NON_OPERATOR_AUTHORITY_REQUIRED, CODE_OPERATOR_REQUIRED, CODE_UNAUTHORIZED_PEER_UID,
    CODE_UNTRUSTED_OUTCOME_ORIGIN, CODE_WORKER_CANNOT_REPORT_UNKNOWN, CODE_ZOMBIE_BOUND_EXCEEDED,
    MAX_WARDEN_IPC_LINE_BYTES, WARDEN_GLOBAL_ADDRESS,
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

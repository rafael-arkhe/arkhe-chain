use arkhe_kernel::{
    warden_client::{canonical_grant_id, WardenCapabilityChecker},
    CapabilityChecker, GateDecision, UnixSocketWardenClient, WardenClient,
};
use arkhe_warden::{
    current_effective_uid, serve_unix_socket, AuthorityRole, InitialWardenMode, ResetLatchOrder,
    WardenEngine, WardenPeerPolicy, WARDEN_GLOBAL_ADDRESS,
};
use ed25519_dalek::SigningKey;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-kernel-warden-{}-{}-{}",
        label,
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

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
async fn kernel_warden_capability_checker_enforces_w1_to_w4_and_fails_closed() {
    let dir = temp_dir("ipc");
    let db_path = dir.join("warden.sqlite");
    let sock_path = dir.join("warden.sock");
    let uid = current_effective_uid().unwrap();

    // Sem socket configurado -> fail-closed.
    let unconfigured = WardenCapabilityChecker::unconfigured();
    assert!(matches!(
        unconfigured
            .check_capability("agent-k", "publish", "prod", 1_700_000_000)
            .await,
        GateDecision::Deny { .. }
    ));

    // Socket inexistente -> fail-closed.
    let missing =
        WardenCapabilityChecker::new(dir.join("missing.sock"), Duration::from_millis(200));
    assert!(matches!(
        missing
            .check_capability("agent-k", "publish", "prod", 1_700_000_000)
            .await,
        GateDecision::Deny { .. }
    ));

    let safety_officer_sk = SigningKey::from_bytes(&[0x55u8; 32]);
    let mut trusted_authorities = BTreeMap::new();
    trusted_authorities.insert(
        "safety-officer-kernel".to_string(),
        (
            safety_officer_sk.verifying_key(),
            AuthorityRole::SafetyOfficer,
        ),
    );
    let policy = WardenPeerPolicy::new(vec![], vec![], vec![uid], None).unwrap();
    let engine = Arc::new(
        WardenEngine::open_with_mode(&db_path, policy, InitialWardenMode::Open)
            .unwrap()
            .with_trusted_authorities(trusted_authorities),
    );
    let (tx, rx) = watch::channel(false);
    let sock_clone = sock_path.clone();
    let server = tokio::spawn(async move { serve_unix_socket(&sock_clone, engine, rx).await });
    wait_for_socket(&sock_path).await;

    let checker = WardenCapabilityChecker::new(sock_path.clone(), Duration::from_secs(2));
    let client = UnixSocketWardenClient::new(sock_path.clone(), Duration::from_secs(2));

    // W1: permitido inicialmente.
    assert!(matches!(
        checker
            .check_capability("agent-k", "publish", "prod", 1_700_000_001)
            .await,
        GateDecision::Allow { .. }
    ));

    // W2: revoga concessão; W1 passa a negar permanentemente.
    let grant_id = canonical_grant_id("agent-k", "publish", "prod");
    client
        .revoke_grant(&grant_id, "agent-k", "revogacao_kernel")
        .await
        .unwrap();
    assert!(matches!(
        checker
            .check_capability("agent-k", "publish", "prod", 1_700_000_002)
            .await,
        GateDecision::Deny { .. }
    ));

    // W3 + W4: halt seguido de reset restaura outra concessão mas preserva a revogada.
    client.engage_halt("parada_emergencial").await.unwrap();
    assert!(matches!(
        checker
            .check_capability("agent-k", "read", "prod", 1_700_000_003)
            .await,
        GateDecision::Deny { .. }
    ));
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let reset_order = ResetLatchOrder {
        order_id: "ord-kernel-ipc-reset-1".into(),
        issuer: "safety-officer-kernel".into(),
        target_address: WARDEN_GLOBAL_ADDRESS.into(),
        role: AuthorityRole::SafetyOfficer,
        reason: "retomada_safety_officer".into(),
        issued_at: now_secs,
        ttl_secs: 60,
    }
    .sign(&safety_officer_sk)
    .unwrap();
    client.reset_with_signed_order(&reset_order).await.unwrap();
    assert!(matches!(
        checker
            .check_capability("agent-k", "read", "prod", 1_700_000_004)
            .await,
        GateDecision::Allow { .. }
    ));
    assert!(matches!(
        checker
            .check_capability("agent-k", "publish", "prod", 1_700_000_005)
            .await,
        GateDecision::Deny { .. }
    ));

    let _ = tx.send(true);
    server.await.unwrap().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

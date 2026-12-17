use arkhe_openclaw::GatewayTrustPolicy;
use ed25519_dalek::SigningKey;
use governance_sidecar::{
    GovernanceConfig, GovernanceEngine, IpcRequest, IpcResponse, SidecarIpcClient, SidecarServer,
};
use rand::rngs::OsRng;
use std::collections::HashMap;

#[tokio::test]
async fn governance_sidecar_ipc_health_and_check_health_cli() {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-gov-sidecar-health-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let socket_path = dir.join("sidecar.sock");

    let mut rng = OsRng;
    let sidecar_signing_key = SigningKey::generate(&mut rng);
    let validator_key = SigningKey::generate(&mut rng);
    let operator_key = SigningKey::generate(&mut rng);

    let mut validators = HashMap::new();
    validators.insert("validator_0".to_string(), validator_key.verifying_key());
    let mut human_operators = HashMap::new();
    human_operators.insert("operator_0".to_string(), operator_key.verifying_key());

    let engine = GovernanceEngine::new(GovernanceConfig {
        sidecar_signing_key,
        validators,
        byzantine_nodes: 0,
        human_operators,
        human_quorum_threshold: 1,
        lease_ttl_secs: 60,
        ledger_path: None,
        replay_journal_path: None,
        trusted_telemetry_pubkeys: vec![validator_key.verifying_key().to_bytes()],
        policy_manifest: None,
        gateway_policy: GatewayTrustPolicy::default(),
    })
    .unwrap();

    let server = SidecarServer::bind(&socket_path, engine).unwrap();
    let handle = tokio::spawn(async move {
        let _ = server.serve().await;
    });

    let client = SidecarIpcClient::new(&socket_path);
    let resp = client.send(&IpcRequest::Health).await.unwrap();
    match resp {
        IpcResponse::Health { ready, .. } => assert!(ready, "sidecar IPC deve responder pronto"),
        other => panic!("resposta inesperada de saúde IPC: {other:?}"),
    }

    handle.abort();

    let missing = dir.join("missing.sock");
    let missing_client = SidecarIpcClient::new(&missing);
    assert!(
        missing_client.send(&IpcRequest::Health).await.is_err(),
        "socket ausente deve falhar fechado"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

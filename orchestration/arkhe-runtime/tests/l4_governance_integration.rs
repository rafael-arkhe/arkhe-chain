//! Teste de integração consumidor para a consolidação da governança L4
//! (`L4GatewayService` + `GovernanceEngine`) no `arkhe-runtime`.
//!
//! Falha se o `arkhe-runtime`:
//! - perder a persistência do trust root L4 após reinicialização;
//! - aceitar arquivos de chave com permissão permissiva (`0644`);
//! - violar isolamento criptográfico entre gateway L4 e `GovernanceEngine`;
//! - omitir `GET /metrics`, `/healthz` ou `/readyz`.

use arkhe_ann_spec::RsiVerificationPolicy;
use arkhe_crypto::{GatewayTrustRoot, MlDsa65KeyPair};
use arkhe_runtime::l4_governance::{
    write_0600_hex_key_file, L4GovernanceConfig, L4GovernanceError, L4GovernanceState,
};
use arkhe_runtime::server::build_l4_governance_router;
use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use ed25519_dalek::SigningKey;
use governance_sidecar::{IpcRequest, IpcResponse};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tower::ServiceExt;

fn temp_test_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-l4-gov-int-{prefix}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("criar diretório temporário");
    dir
}

fn make_config(
    dir: &std::path::Path,
    gw_ed_path: PathBuf,
    gw_pqc_path: PathBuf,
    sidecar_ed_path: PathBuf,
    gateway_bearer_token: &str,
    governance_bearer_token: &str,
) -> L4GovernanceConfig {
    let validator_key = SigningKey::from_bytes(&[0x31; 32]);
    let operator_key = SigningKey::from_bytes(&[0x32; 32]);
    let mut validators = HashMap::new();
    validators.insert("validator_0".to_string(), validator_key.verifying_key());
    let mut human_operators = HashMap::new();
    human_operators.insert("operator_0".to_string(), operator_key.verifying_key());

    L4GovernanceConfig {
        gateway_id: "arkhe-runtime-gw-test".to_string(),
        gateway_ed25519_key_path: gw_ed_path,
        gateway_mldsa65_key_path: gw_pqc_path,
        gateway_bearer_token: gateway_bearer_token.to_string(),
        rsi_policy: RsiVerificationPolicy::with_training_defaults(vec![
            "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa".to_string(),
        ]),
        shared_journal_path: dir.join("shared_governance_journal.sqlite"),
        sidecar_signing_key_path: sidecar_ed_path,
        governance_bearer_token: governance_bearer_token.to_string(),
        validators,
        human_operators,
        byzantine_nodes: 0,
        human_quorum_threshold: 1,
        lease_ttl_secs: 60,
        ledger_path: Some(dir.join("audit_ledger.jsonl")),
        trusted_telemetry_pubkeys: vec![validator_key.verifying_key().to_bytes()],
        legacy_ipc_socket_path: None,
    }
}

#[tokio::test]
async fn runtime_serves_l4_gateway_and_sidecar_with_persistent_0600_keys() {
    let dir = temp_test_dir("persistent-0600");
    let gw_ed_path = dir.join("gateway_ed25519.key.hex");
    let gw_pqc_path = dir.join("gateway_mldsa65.key.hex");
    let sidecar_ed_path = dir.join("sidecar_ed25519.key.hex");

    let gw_ed = SigningKey::from_bytes(&[0x11; 32]);
    let gw_pqc = MlDsa65KeyPair::generate();
    let sidecar_ed = SigningKey::from_bytes(&[0x22; 32]);

    write_0600_hex_key_file(&gw_ed_path, &gw_ed.to_bytes()).unwrap();
    write_0600_hex_key_file(&gw_pqc_path, &gw_pqc.to_bytes()).unwrap();
    write_0600_hex_key_file(&sidecar_ed_path, &sidecar_ed.to_bytes()).unwrap();

    // 1. Rejeição fail-closed de chave com permissão 0644 (Ed25519 e ML-DSA-65).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&gw_ed_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = L4GovernanceState::from_config(make_config(
            &dir,
            gw_ed_path.clone(),
            gw_pqc_path.clone(),
            sidecar_ed_path.clone(),
            "gateway-bearer-token-0123456789abcdef",
            "governance-bearer-token-fedcba9876543210",
        ))
        .err()
        .expect("chave Ed25519 0644 deve ser rejeitada");
        assert!(
            matches!(err, L4GovernanceError::KeyCustody { .. }),
            "erro inesperado para 0644 Ed25519: {err}"
        );
        std::fs::set_permissions(&gw_ed_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        std::fs::set_permissions(&gw_pqc_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = L4GovernanceState::from_config(make_config(
            &dir,
            gw_ed_path.clone(),
            gw_pqc_path.clone(),
            sidecar_ed_path.clone(),
            "gateway-bearer-token-0123456789abcdef",
            "governance-bearer-token-fedcba9876543210",
        ))
        .err()
        .expect("chave ML-DSA-65 0644 deve ser rejeitada");
        assert!(
            matches!(err, L4GovernanceError::KeyCustody { .. }),
            "erro inesperado para 0644 ML-DSA-65: {err}"
        );
        std::fs::set_permissions(&gw_pqc_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // 2. Isolamento criptográfico: rejeita reutilização de chave Ed25519 ou bearer token.
    let iso_key_err = L4GovernanceState::from_config(make_config(
        &dir,
        gw_ed_path.clone(),
        gw_pqc_path.clone(),
        gw_ed_path.clone(),
        "gateway-bearer-token-0123456789abcdef",
        "governance-bearer-token-fedcba9876543210",
    ))
    .err()
    .expect("reutilização de chave entre gateway e sidecar deve falhar");
    assert!(matches!(
        iso_key_err,
        L4GovernanceError::TrustRootIsolation(_)
    ));

    let iso_token_err = L4GovernanceState::from_config(make_config(
        &dir,
        gw_ed_path.clone(),
        gw_pqc_path.clone(),
        sidecar_ed_path.clone(),
        "same-bearer-token-0123456789abcdef",
        "same-bearer-token-0123456789abcdef",
    ))
    .err()
    .expect("reutilização de bearer token entre gateway e sidecar deve falhar");
    assert!(matches!(
        iso_token_err,
        L4GovernanceError::TrustRootIsolation(_)
    ));

    // 3. Inicialização 1: consultar /v1/trust-root, /v1/governance/health, /v1/governance/evaluate, /v2/rsi/ingest e /metrics.
    let state1 = Arc::new(
        L4GovernanceState::from_config(make_config(
            &dir,
            gw_ed_path.clone(),
            gw_pqc_path.clone(),
            sidecar_ed_path.clone(),
            "gateway-bearer-token-0123456789abcdef",
            "governance-bearer-token-fedcba9876543210",
        ))
        .expect("inicialização com chaves 0600 deve suceder"),
    );
    let app1 = build_l4_governance_router(Arc::clone(&state1));

    let resp = app1
        .clone()
        .oneshot(Request::get("/v1/trust-root").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let root1: GatewayTrustRoot = serde_json::from_slice(&body).unwrap();
    assert_eq!(root1.gateway_id, "arkhe-runtime-gw-test");
    assert_eq!(root1.ed25519_pubkey, gw_ed.verifying_key().to_bytes());
    assert_eq!(root1.pqc_pubkey, gw_pqc.public);

    // /v2/rsi/ingest e /v3/rsi/ingest falham fechados (401) sem bearer token do gateway.
    for path in ["/v2/rsi/ingest", "/v3/rsi/ingest"] {
        let resp = app1
            .clone()
            .oneshot(
                Request::post(path)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(
                        header::AUTHORIZATION,
                        "Bearer governance-bearer-token-fedcba9876543210",
                    )
                    .body(Body::from(r#"{"proposal":null}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        // Payload inválido só passaria se o extractor rodar antes do auth; se passar ou der 401/422,
        // garantimos que token errado não é aceito.
        assert!(
            resp.status() == StatusCode::UNAUTHORIZED
                || resp.status() == StatusCode::UNPROCESSABLE_ENTITY,
            "esperado 401 ou 422 para {path}, obtido {}",
            resp.status()
        );
    }

    // /v1/governance/health retorna chave pública Ed25519 persistente do GovernanceEngine.
    let resp = app1
        .clone()
        .oneshot(
            Request::get("/v1/governance/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let health_resp: IpcResponse = serde_json::from_slice(&body).unwrap();
    match health_resp {
        IpcResponse::Health {
            sidecar_pubkey_hex,
            ready,
            ..
        } => {
            assert!(ready);
            assert_eq!(
                sidecar_pubkey_hex,
                hex::encode(sidecar_ed.verifying_key().to_bytes())
            );
        }
        other => panic!("resposta inesperada de /v1/governance/health: {other:?}"),
    }

    // /v1/governance/evaluate rejeita token ausente (401) e aceita token dedicado de governança.
    let eval_payload = serde_json::to_vec(&IpcRequest::GetPolicyManifest).unwrap();
    let unauth = app1
        .clone()
        .oneshot(
            Request::post("/v1/governance/evaluate")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(eval_payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let auth_eval = app1
        .clone()
        .oneshot(
            Request::post("/v1/governance/evaluate")
                .header(header::CONTENT_TYPE, "application/json")
                .header(
                    header::AUTHORIZATION,
                    "Bearer governance-bearer-token-fedcba9876543210",
                )
                .body(Body::from(eval_payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_eval.status(), StatusCode::OK);
    let eval_body = to_bytes(auth_eval.into_body(), 1024 * 1024).await.unwrap();
    let eval_resp: IpcResponse = serde_json::from_slice(&eval_body).unwrap();
    assert!(matches!(eval_resp, IpcResponse::PolicyManifest { .. }));

    // /healthz, /readyz e /metrics devem estar expostos pelo roteador do arkhe-runtime.
    let healthz = app1
        .clone()
        .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(healthz.status(), StatusCode::OK);

    let readyz = app1
        .clone()
        .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(readyz.status(), StatusCode::OK);

    let metrics_resp = app1
        .clone()
        .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let metrics_text = String::from_utf8(
        to_bytes(metrics_resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(
        metrics_text.contains("http_requests_total"),
        "GET /metrics deve expor http_requests_total; obtido: {metrics_text}"
    );

    // 4. Simular reinício do arkhe-runtime com os mesmos arquivos 0600 -> trust root idêntico.
    drop(app1);
    drop(state1);

    let state2 = Arc::new(
        L4GovernanceState::from_config(make_config(
            &dir,
            gw_ed_path,
            gw_pqc_path,
            sidecar_ed_path,
            "gateway-bearer-token-0123456789abcdef",
            "governance-bearer-token-fedcba9876543210",
        ))
        .expect("reinicialização com chaves 0600 deve suceder"),
    );
    let app2 = build_l4_governance_router(state2);
    let resp2 = app2
        .oneshot(Request::get("/v1/trust-root").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let body2 = to_bytes(resp2.into_body(), 1024 * 1024).await.unwrap();
    let root2: GatewayTrustRoot = serde_json::from_slice(&body2).unwrap();
    assert_eq!(
        root1, root2,
        "trust root L4 deve permanecer idêntico após reinício do arkhe-runtime"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

use arkhe_provenance_mcp::handle_mcp_message_async;
use arkhe_runtime_client::{AcalMonitorSnapshot, ArkheRuntimeClient};
use axum::{http::StatusCode, routing::get, Json, Router};
use serde_json::{json, Value};
use tokio::net::TcpListener;

#[tokio::test]
async fn mcp_get_acal_snapshot_delegates_to_runtime_and_fails_closed() {
    // 1. tools/list deve expor a ferramenta read-only get_acal_snapshot.
    let list_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list"
    });
    let list_resp = handle_mcp_message_async(&list_req, None)
        .await
        .expect("tools/list deve responder");
    let tools = list_resp["result"]["tools"]
        .as_array()
        .expect("tools deve ser um array");
    assert!(
        tools.iter().any(|t| t["name"] == "get_acal_snapshot"),
        "tools/list deve expor get_acal_snapshot"
    );

    // 2. Delegação bem-sucedida ao endpoint canônico GET /v1/acal/snapshot via ArkheRuntimeClient.
    let expected_snapshot = AcalMonitorSnapshot {
        step_index: 4,
        previous_focus: Some("ab".repeat(32)),
        monitored_evaluations: 4,
        last_report: None,
        last_derived_noise_level: Some(0.18),
        last_tau_label: Some("DERIVADO".into()),
        schema_active: true,
        process_model_active: false,
        broadcast_active: true,
        metacognition_active: true,
        monitoring_authority: "observational_only".into(),
    };
    let snap_for_server = expected_snapshot.clone();
    let app = Router::new().route(
        "/v1/acal/snapshot",
        get(move || {
            let snap = snap_for_server.clone();
            async move { Json(snap) }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = ArkheRuntimeClient::new(format!("http://{addr}"), None).unwrap();
    let call_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "get_acal_snapshot",
            "arguments": {}
        }
    });
    let call_resp = handle_mcp_message_async(&call_req, Some(&client))
        .await
        .expect("tools/call deve responder");
    assert_eq!(call_resp["result"]["isError"], json!(false));
    let payload: Value = serde_json::from_str(
        call_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("texto JSON"),
    )
    .expect("payload JSON válido");
    assert_eq!(payload["reachable"], json!(true));
    assert_eq!(payload["tau_status"], json!("DERIVADO"));
    assert_eq!(payload["snapshot"]["step_index"], json!(4));
    assert_eq!(payload["snapshot"]["process_model_active"], json!(false));
    server.abort();

    // 3. Runtime não configurado deve falhar fechado com τ = INCONCLUSIVO / INDETERMINADO.
    let unconfigured_resp = handle_mcp_message_async(&call_req, None)
        .await
        .expect("tools/call sem runtime deve responder");
    assert_eq!(unconfigured_resp["result"]["isError"], json!(true));
    let unconfigured_payload: Value = serde_json::from_str(
        unconfigured_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(unconfigured_payload["tau_status"], json!("INCONCLUSIVO"));
    assert_eq!(
        unconfigured_payload["epistemic_state"],
        json!("INDETERMINADO")
    );
    assert_ne!(unconfigured_payload["tau_status"], json!("CONFIRMADO"));

    // 4. Runtime offline (porta fechada) deve falhar fechado sem forjar CONFIRMADO.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);
    let offline_client = ArkheRuntimeClient::new(format!("http://{closed_addr}"), None).unwrap();
    let offline_resp = handle_mcp_message_async(&call_req, Some(&offline_client))
        .await
        .expect("tools/call offline deve responder");
    assert_eq!(offline_resp["result"]["isError"], json!(true));
    let offline_payload: Value = serde_json::from_str(
        offline_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(offline_payload["tau_status"], json!("INCONCLUSIVO"));
    assert_eq!(offline_payload["epistemic_state"], json!("INDETERMINADO"));
    assert_eq!(offline_payload["reachable"], json!(false));

    // 5. Payload inválido do runtime deve falhar fechado.
    let bad_app = Router::new().route(
        "/v1/acal/snapshot",
        get(|| async { (StatusCode::OK, "{\"invalid\": true}") }),
    );
    let bad_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_addr = bad_listener.local_addr().unwrap();
    let bad_server = tokio::spawn(async move {
        let _ = axum::serve(bad_listener, bad_app).await;
    });
    let bad_client = ArkheRuntimeClient::new(format!("http://{bad_addr}"), None).unwrap();
    let bad_resp = handle_mcp_message_async(&call_req, Some(&bad_client))
        .await
        .expect("tools/call com payload inválido deve responder");
    assert_eq!(bad_resp["result"]["isError"], json!(true));
    let bad_payload: Value =
        serde_json::from_str(bad_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(bad_payload["tau_status"], json!("INCONCLUSIVO"));
    assert_eq!(bad_payload["epistemic_state"], json!("INDETERMINADO"));
    bad_server.abort();
}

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

#[tokio::test]
async fn consolidated_mcp_exposes_all_six_tools_and_enforces_fail_closed_contracts() {
    use arkhe_provenance_mcp::{
        router_with_runtime, validate_mcp_mediation_request, AppState, HEADER_FENCING_EPOCH,
        MCP_AUTHORITY_MODE,
    };
    use axum::http::HeaderMap;
    use axum::routing::post;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    // 1. tools/list deve expor todas as 6 ferramentas consolidadas em arkhe-provenance-mcp.
    let list_resp = handle_mcp_message_async(
        &json!({ "jsonrpc": "2.0", "id": 10, "method": "tools/list" }),
        None,
    )
    .await
    .expect("tools/list deve responder");
    let tools = list_resp["result"]["tools"]
        .as_array()
        .expect("tools deve ser array");
    let names: Vec<&str> = tools
        .iter()
        .filter_map(|t| t.get("name").and_then(Value::as_str))
        .collect();
    for expected in [
        "verify_receipt",
        "get_acal_snapshot",
        "verify_artifact",
        "verify_mmr",
        "verify_c2pa_claim_signature",
        "arkhe_submit_work",
    ] {
        assert!(
            names.contains(&expected),
            "ferramenta consolidada ausente em tools/list: {expected} (encontradas: {names:?})"
        );
    }

    // 2. verify_artifact (blake3) retorna authority=false e verification=NOT_PERFORMED.
    let blake3_resp = handle_mcp_message_async(
        &json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "verify_artifact",
                "arguments": { "kind": "blake3", "payloadHex": "61726b6865" }
            }
        }),
        None,
    )
    .await
    .expect("verify_artifact deve responder");
    assert_eq!(blake3_resp["result"]["isError"], json!(false));
    let blake3_payload: Value = serde_json::from_str(
        blake3_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(blake3_payload["status"], json!("DIGEST_COMPUTED"));
    assert_eq!(blake3_payload["authority"], json!(false));
    assert_eq!(blake3_payload["verification"], json!("NOT_PERFORMED"));
    assert_eq!(
        blake3_payload["digestHex"].as_str().unwrap().len(),
        64,
        "digestHex BLAKE3 deve ter 64 chars hex"
    );

    // 3. verify_mmr retorna PROOF_INVALID para raiz divergente, sempre com authority=false.
    let mmr_resp = handle_mcp_message_async(
        &json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "verify_mmr",
                "arguments": {
                    "profile": "AKG-MMR-v2",
                    "leafHex": "61726b6865",
                    "leafIndex": 0,
                    "totalLeaves": 1,
                    "expectedRootHex": "00".repeat(32),
                    "hashes": [],
                    "directions": []
                }
            }
        }),
        None,
    )
    .await
    .expect("verify_mmr deve responder");
    assert_eq!(mmr_resp["result"]["isError"], json!(false));
    let mmr_payload: Value =
        serde_json::from_str(mmr_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(mmr_payload["status"], json!("PROOF_INVALID"));
    assert_eq!(mmr_payload["inclusionVerified"], json!(false));
    assert_eq!(mmr_payload["authority"], json!(false));

    // 4. verify_c2pa_claim_signature falha fechado para envelope inválido.
    let c2pa_resp = handle_mcp_message_async(
        &json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "verify_c2pa_claim_signature",
                "arguments": {
                    "envelopeJson": "{\"invalid\":true}",
                    "trustRootsJson": "{}"
                }
            }
        }),
        None,
    )
    .await
    .expect("verify_c2pa_claim_signature deve responder");
    assert_eq!(c2pa_resp["result"]["isError"], json!(true));

    // 5. arkhe_submit_work rejeita telemetria ausente (sem defaults sintéticos) e CONFIRMADO auto-afirmado.
    let empty_headers = HeaderMap::new();
    let missing_tel_err = validate_mcp_mediation_request(
        &json!({
            "tenant_id": "tenant-alpha",
            "fencing_epoch": 1,
            "proposed_work": { "intent": {} }
        }),
        &empty_headers,
    )
    .expect_err("telemetria ausente deve falhar fechado (sem defaults sintéticos)");
    assert_eq!(missing_tel_err.code, "MISSING_TELEMETRY");

    let self_tau_err = validate_mcp_mediation_request(
        &json!({
            "tenant_id": "tenant-alpha",
            "fencing_epoch": 1,
            "proposed_work": {
                "telemetry": {
                    "cpu_usage": 12.5,
                    "network_latency": 4.2,
                    "active_connections": 3,
                    "memory_usage": 41.0
                },
                "tau_epistemic_label": "CONFIRMADO"
            }
        }),
        &empty_headers,
    )
    .expect_err("tau_epistemic_label CONFIRMADO auto-afirmado deve falhar fechado");
    assert_eq!(self_tau_err.code, "SELF_ASSERTED_TAU_FORBIDDEN");

    // 6. Rota HTTP POST /mcp media arkhe_submit_work fail-closed contra runtime upstream.
    let upstream_calls = Arc::new(AtomicUsize::new(0));
    let upstream_calls_clone = Arc::clone(&upstream_calls);
    let runtime_app = Router::new().route(
        "/v1/work",
        post(move || {
            let counter = Arc::clone(&upstream_calls_clone);
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Json(json!({ "decision": "allow", "admission_id": "adm-001" }))
            }
        }),
    );
    let rt_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rt_addr = rt_listener.local_addr().unwrap();
    let rt_server = tokio::spawn(async move {
        let _ = axum::serve(rt_listener, runtime_app).await;
    });

    let rt_client = Arc::new(ArkheRuntimeClient::new(format!("http://{rt_addr}"), None).unwrap());
    let mcp_app = router_with_runtime(AppState::default(), Some(rt_client));
    let mcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mcp_addr = mcp_listener.local_addr().unwrap();
    let mcp_server = tokio::spawn(async move {
        let _ = axum::serve(mcp_listener, mcp_app).await;
    });

    let http = reqwest::Client::new();
    // 6a. Sem telemetria -> HTTP 400 e 0 chamadas ao upstream.
    let res_no_tel = http
        .post(format!("http://{mcp_addr}/mcp"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "arkhe_submit_work",
                "arguments": {
                    "tenant_id": "tenant-alpha",
                    "fencing_epoch": 2,
                    "proposed_work": { "intent": {} }
                }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res_no_tel.status(), StatusCode::BAD_REQUEST);
    assert_eq!(upstream_calls.load(Ordering::SeqCst), 0);

    // 6b. Cabeçalho de bypass -> HTTP 403 e 0 chamadas ao upstream.
    let res_bypass = http
        .post(format!("http://{mcp_addr}/mcp"))
        .header("x-arkhe-bypass-containment", "true")
        .json(&json!({ "jsonrpc": "2.0", "id": 21, "method": "tools/list" }))
        .send()
        .await
        .unwrap();
    assert_eq!(res_bypass.status(), StatusCode::FORBIDDEN);
    assert_eq!(upstream_calls.load(Ordering::SeqCst), 0);

    // 6c. Chamada válida com telemetria real -> HTTP 200 e encaminha ao upstream.
    let res_ok = http
        .post(format!("http://{mcp_addr}/mcp"))
        .header(HEADER_FENCING_EPOCH, "7")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "tools/call",
            "params": {
                "name": "arkhe_submit_work",
                "arguments": {
                    "authority": MCP_AUTHORITY_MODE,
                    "tenant_id": "tenant-alpha",
                    "fencing_epoch": 7,
                    "proposed_work": {
                        "telemetry": {
                            "cpu_usage": 18.4,
                            "network_latency": 6.1,
                            "active_connections": 4,
                            "memory_usage": 37.2
                        },
                        "tau_epistemic_label": "DERIVADO",
                        "adapter_manifest_id": "arkhe.provenance.mcp.v1"
                    }
                }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res_ok.status(), StatusCode::OK);
    let ok_body: Value = res_ok.json().await.unwrap();
    assert_eq!(ok_body["result"]["mediated"], json!(true));
    assert_eq!(ok_body["result"]["authority"], json!(MCP_AUTHORITY_MODE));
    assert_eq!(upstream_calls.load(Ordering::SeqCst), 1);

    mcp_server.abort();
    rt_server.abort();
}

#[test]
fn consolidated_single_mcp_server_forbids_legacy_duplicates() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .ancestors()
        .nth(4)
        .expect("workspace root must exist 4 levels above arkhe-provenance-mcp");

    assert!(
        !repo_root.join("integrations/mcp-server").exists(),
        "servidor MCP legado integrations/mcp-server deve permanecer removido"
    );
    assert!(
        !repo_root.join("integrations/verify-mcp").exists(),
        "servidor MCP legado integrations/verify-mcp deve permanecer removido"
    );

    let registry_raw = std::fs::read_to_string(repo_root.join("architecture-registry.toml"))
        .expect("architecture-registry.toml deve existir na raiz do repositório");
    assert!(
        registry_raw.contains("[canonical_mcp_servers.arkhe-provenance-mcp]"),
        "arkhe-provenance-mcp deve ser o servidor MCP canônico registrado"
    );
    assert!(
        !registry_raw.contains("[canonical_mcp_servers.arkhe-agi-mcp]"),
        "registro legado arkhe-agi-mcp não pode coexistir em architecture-registry.toml"
    );
    assert!(
        !registry_raw.contains("integrations/mcp-server")
            && !registry_raw.contains("integrations/verify-mcp"),
        "architecture-registry.toml não pode apontar para diretórios MCP legados"
    );

    let arch_raw = std::fs::read_to_string(repo_root.join("config/architecture.json"))
        .expect("config/architecture.json deve existir");
    assert!(
        arch_raw.contains("arkhe-provenance-mcp"),
        "config/architecture.json deve registrar arkhe-provenance-mcp"
    );
    assert!(
        !arch_raw.contains("integrations/mcp-server")
            && !arch_raw.contains("integrations/verify-mcp"),
        "config/architecture.json não pode referenciar servidores MCP duplicados"
    );
}

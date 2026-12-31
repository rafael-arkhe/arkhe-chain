use arkhe_cognition_bridge::{BridgeConfig, PythonCognitionBridge};
use arkhe_core::CanonicalEncode;
use arkhe_kernel::{
    kill_switch_model::EStopState, AgiGateBinding, ContainmentGate, UnixSocketCapabilityChecker,
};
use arkhe_runtime::{
    ap2_role_connector::build_ap2_role_router_from_env,
    control_plane::{
        self, load_trust_store_from_json_with_options, ControlPlaneAdmission, ControlPlaneEndpoint,
        PgBrokerDispatchEnqueue,
    },
    exec_dispatch::ExecAdapterCapabilityExecutor,
    federation::{FederationConfig, FederationCoordinator},
    lean_bridge::ConstitutionalLeanVerifier,
    pg_broker::{PgDispatchJournal, PgInitialKillSwitchMode},
    policy::{load_capability_gate_from_env, load_runtime_policy_from_env, TrustStoreLoadOptions},
    server::{build_router, LiveDispatchPipeline, LiveState},
    Runtime,
};
use arkhe_verify_core::absence::ExpectationSpec;
use arkhe_wormgraph::{
    absence::audit_and_record, postgres::PgWormGraph, retention::RetentionPolicy,
};
use serde_json::{json, Value};
use std::{env, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1:8788";
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_PROBE_RESPONSE_BYTES: u64 = 64 * 1024;

fn resolve_listen_addr() -> String {
    env::var("ARKHE_LISTEN")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_LISTEN_ADDR.to_string())
}

fn resolve_probe_addr(bind_addr: &str) -> String {
    if let Some(port) = bind_addr.strip_prefix("0.0.0.0:") {
        format!("127.0.0.1:{port}")
    } else if let Some(port) = bind_addr.strip_prefix("[::]:") {
        format!("[::1]:{port}")
    } else if let Some(port) = bind_addr.strip_prefix(":::") {
        format!("[::1]:{port}")
    } else {
        bind_addr.to_string()
    }
}

async fn probe_readyz(addr: &str) -> Result<(), String> {
    let target = resolve_probe_addr(addr);
    tokio::time::timeout(PROBE_TIMEOUT, async move {
        let mut stream = tokio::net::TcpStream::connect(&target)
            .await
            .map_err(|e| format!("falha ao conectar em {target}/readyz: {e}"))?;
        let req = "GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("falha ao enviar sonda /readyz: {e}"))?;
        let mut buf = Vec::new();
        stream
            .take(MAX_PROBE_RESPONSE_BYTES + 1)
            .read_to_end(&mut buf)
            .await
            .map_err(|e| format!("falha ao ler resposta /readyz: {e}"))?;
        if buf.len() as u64 > MAX_PROBE_RESPONSE_BYTES {
            return Err(format!(
                "resposta /readyz excedeu o limite máximo de {MAX_PROBE_RESPONSE_BYTES} bytes"
            ));
        }
        let resp = String::from_utf8(buf)
            .map_err(|e| format!("falha ao decodificar resposta /readyz como UTF-8: {e}"))?;
        let status_line = resp.lines().next().unwrap_or_default();
        if status_line.split_whitespace().nth(1) == Some("200") {
            Ok(())
        } else {
            Err(format!(
                "sonda /readyz retornou status inválido: {status_line}"
            ))
        }
    })
    .await
    .map_err(|_| format!("tempo limite excedido na sonda /readyz em {addr}"))?
}

/// `audit-expectation <spec.json> [from_window]`: one audit pass. Prints the
/// outcome; the caller keeps `next_window` and schedules the next pass.
async fn audit_expectation(path: &str, from_window: u64) -> Result<(), Box<dyn std::error::Error>> {
    let spec: ExpectationSpec = serde_json::from_slice(&std::fs::read(path)?)?;
    let expectation = spec.expectation()?;
    let store = PgWormGraph::connect(&env::var("DATABASE_URL")?, &env::var("ARKHE_TENANT_ID")?)
        .await
        .map_err(std::io::Error::other)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let outcome = audit_and_record(&store, &store, &expectation, from_window, now)
        .await
        .map_err(std::io::Error::other)?;
    let absences: Vec<Value> = outcome
        .absences
        .iter()
        .map(|r| {
            json!({
                "window_index": r.window_index,
                "window_start_unix": r.window_start_unix,
                "window_end_unix": r.window_end_unix,
                "record_hash": r.object_digest().to_hex()
            })
        })
        .collect();
    println!(
        "{}",
        json!({
            "expectation_digest": outcome.expectation_digest.to_hex(),
            "audited_at_unix": now,
            "next_window": outcome.next_window,
            "absences": absences
        })
    );
    Ok(())
}

fn load_optional_verifying_key_from_env(
    var_name: &str,
) -> Result<Option<ed25519_dalek::VerifyingKey>, Box<dyn std::error::Error>> {
    match env::var(var_name) {
        Ok(raw) if !raw.trim().is_empty() => {
            let bytes =
                hex::decode(raw.trim()).map_err(|e| format!("invalid hex in {var_name}: {e}"))?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| format!("{var_name} must be 32 bytes"))?;
            Ok(Some(
                ed25519_dalek::VerifyingKey::from_bytes(&arr)
                    .map_err(|e| format!("invalid {var_name}: {e}"))?,
            ))
        }
        Ok(_) | Err(env::VarError::NotPresent) => Ok(None),
        Err(err) => Err(format!("invalid {var_name}: {err}").into()),
    }
}

/// Subcomando efêmero estritamente em loopback (`127.0.0.1`) para validação HTTP
/// do protocolo ACAL (acoplado, lesionado e controle negativo anti-mimetismo)
/// sem dependência de PostgreSQL e com autoridade estritamente observacional.
async fn run_acal_loopback() -> Result<(), Box<dyn std::error::Error>> {
    use arkhe_cognition_bridge::AcalTelemetryIpc;
    use arkhe_runtime::acal_monitor::AcalMonitorService;
    use axum::{
        extract::State,
        http::StatusCode,
        response::IntoResponse,
        routing::{get, post},
        Json, Router,
    };
    use std::io::Write;
    use std::net::SocketAddr;
    use std::sync::Mutex;

    #[derive(serde::Deserialize)]
    struct LesionRequest {
        target: String,
    }

    struct LoopbackAcalState {
        monitor: Mutex<Arc<AcalMonitorService>>,
    }

    impl LoopbackAcalState {
        fn current(&self) -> Arc<AcalMonitorService> {
            Arc::clone(&self.monitor.lock().unwrap_or_else(|e| e.into_inner()))
        }

        fn reset(&self) -> Arc<AcalMonitorService> {
            let fresh = Arc::new(AcalMonitorService::new());
            let mut guard = self.monitor.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Arc::clone(&fresh);
            fresh
        }
    }

    let listen_raw = env::var("ARKHE_LISTEN").unwrap_or_else(|_| "127.0.0.1:0".into());
    let listen_addr: SocketAddr = listen_raw
        .parse()
        .map_err(|err| format!("ARKHE_LISTEN inválido '{listen_raw}': {err}"))?;
    if !listen_addr.ip().is_loopback() {
        return Err(format!(
            "fail-closed: acal-loopback aceita apenas endereço loopback (recebido {listen_addr})"
        )
        .into());
    }

    let state = Arc::new(LoopbackAcalState {
        monitor: Mutex::new(Arc::new(AcalMonitorService::new())),
    });

    let app = Router::new()
        .route(
            "/healthz",
            get(|| async {
                Json(json!({
                    "status": "ok",
                    "mode": "acal_loopback",
                    "authority": "observational_only",
                }))
            }),
        )
        .route(
            "/v1/acal/snapshot",
            get(|State(s): State<Arc<LoopbackAcalState>>| async move {
                let snapshot = s.current().snapshot();
                Json(json!(snapshot))
            }),
        )
        .route(
            "/v1/acal/evaluate",
            post(
                |State(s): State<Arc<LoopbackAcalState>>,
                 Json(telemetry): Json<AcalTelemetryIpc>| async move {
                    let monitor = s.current();
                    match monitor.ingest_acal_telemetry(&telemetry) {
                        Ok(report) => {
                            let canonical_tau_status = report.provenance.canonical_tau_status();
                            let snapshot = monitor.snapshot();
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "acal_evaluation": report,
                                    "acal_snapshot": snapshot,
                                    "canonical_tau_status": canonical_tau_status,
                                    "authority": "observational_only",
                                })),
                            )
                                .into_response()
                        }
                        Err(err) => (
                            StatusCode::UNPROCESSABLE_ENTITY,
                            Json(json!({
                                "error_code": "ACAL_SCHEMA_INVALID",
                                "reason": err.to_string(),
                                "authority": "observational_only",
                            })),
                        )
                            .into_response(),
                    }
                },
            ),
        )
        .route(
            "/v1/acal/lesion",
            post(
                |State(s): State<Arc<LoopbackAcalState>>, Json(req): Json<LesionRequest>| async move {
                    let monitor = s.current();
                    let applied = match req.target.as_str() {
                        "none" => false,
                        "metacognition" | "lesion_metacognition" => monitor.lesion_metacognition(),
                        "broadcast" | "lesion_broadcast" => monitor.lesion_broadcast(),
                        "attention_schema" | "lesion_attention_schema" => {
                            monitor.lesion_attention_schema()
                        }
                        "process_self_model" | "lesion_process_self_model" => {
                            monitor.lesion_process_self_model()
                        }
                        other => {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(json!({
                                    "error_code": "ACAL_LESION_TARGET_INVALID",
                                    "reason": format!("alvo de lesão desconhecido: '{other}'"),
                                    "authority": "observational_only",
                                })),
                            )
                                .into_response();
                        }
                    };
                    let snapshot = monitor.snapshot();
                    (
                        StatusCode::OK,
                        Json(json!({
                            "target": req.target,
                            "applied": applied,
                            "acal_snapshot": snapshot,
                            "authority": "observational_only",
                        })),
                    )
                        .into_response()
                },
            ),
        )
        .route(
            "/v1/acal/reset",
            post(|State(s): State<Arc<LoopbackAcalState>>| async move {
                let monitor = s.reset();
                let snapshot = monitor.snapshot();
                Json(json!({
                    "reset": true,
                    "acal_snapshot": snapshot,
                    "authority": "observational_only",
                }))
            }),
        )
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(listen_addr).await?;
    let bound_addr = listener.local_addr()?;
    println!("ARKHE_ACAL_LOOPBACK_ADDR={bound_addr}");
    std::io::stdout().flush()?;
    axum::serve(listener, app)
        .with_graceful_shutdown(arkhe_telemetry::shutdown_signal())
        .await?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if env::args().skip(1).any(|arg| arg == "--probe-readyz") {
        return probe_readyz(&resolve_listen_addr())
            .await
            .map_err(|err| format!("arkhe-runtime: erro: {err}").into());
    }
    if env::args().nth(1).as_deref() == Some("acal-loopback") {
        return run_acal_loopback().await;
    }
    if env::args().nth(1).as_deref() == Some("migrate") {
        let telemetry = arkhe_telemetry::init("arkhe-runtime", "info,arkhe_runtime=info")
            .await
            .map_err(std::io::Error::other)?;
        PgWormGraph::migrate(&env::var("DATABASE_URL")?)
            .await
            .map_err(std::io::Error::other)?;
        tracing::info!(
            service = "arkhe-runtime",
            "arkhe-sql migrations applied and checksums verified"
        );
        telemetry.shutdown().await;
        return Ok(());
    }
    if env::args().nth(1).as_deref() == Some("audit-expectation") {
        let path = env::args()
            .nth(2)
            .ok_or("usage: arkhe-runtime audit-expectation <spec.json> [from_window]")?;
        let from_window = env::args()
            .nth(3)
            .map(|v| v.parse())
            .transpose()?
            .unwrap_or(0);
        return audit_expectation(&path, from_window).await;
    }

    let telemetry = arkhe_telemetry::init("arkhe-runtime", "info,arkhe_runtime=info")
        .await
        .map_err(std::io::Error::other)?;

    let retention_policy = RetentionPolicy::from_settings(
        env::var("ARKHE_EVIDENCE_RETENTION_DAYS").ok().as_deref(),
        env::var("ARKHE_EVIDENCE_IMMEDIATE_DAYS").ok().as_deref(),
    )
    .map_err(std::io::Error::other)?;
    let token = env::var("ARKHE_API_TOKEN")?;
    if token.len() < 32 {
        return Err("ARKHE_API_TOKEN must contain at least 32 bytes".into());
    }
    let actor = env::var("ARKHE_ACTOR")?;
    if actor.trim().is_empty() {
        return Err("ARKHE_ACTOR is required".into());
    }
    let (policy_resolver, policy) =
        load_runtime_policy_from_env().map_err(std::io::Error::other)?;
    let capability_gate = load_capability_gate_from_env().map_err(std::io::Error::other)?;
    let tenant_id = env::var("ARKHE_TENANT_ID")?;
    let db_url = env::var("DATABASE_URL")?;
    let store = Arc::new(
        PgWormGraph::connect(&db_url, &tenant_id)
            .await
            .map_err(std::io::Error::other)?,
    );
    let trust_store = match env::var("ARKHE_POLICY_TRUST_STORE") {
        Ok(path) => {
            let raw = std::fs::read_to_string(&path)?;
            let trust_opts =
                TrustStoreLoadOptions::production_from_env().map_err(std::io::Error::other)?;
            load_trust_store_from_json_with_options(&raw, trust_opts)
                .map_err(std::io::Error::other)?
        }
        Err(_) => arkhe_governance::policy_bundle::TrustStore::new(),
    };
    let min_policy_version: u64 = env::var("ARKHE_MIN_POLICY_VERSION")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let dispatch_db_url =
        env::var("ARKHE_DISPATCH_DATABASE_URL").unwrap_or_else(|_| db_url.clone());
    let dispatch_queue = Arc::new(
        PgBrokerDispatchEnqueue::connect(&dispatch_db_url, &tenant_id)
            .await
            .map_err(std::io::Error::other)?,
    );
    let telemetry_verifying_key =
        load_optional_verifying_key_from_env("ARKHE_TELEMETRY_VERIFYING_KEY_HEX")?;
    let domain_evidence_verifying_key =
        load_optional_verifying_key_from_env("ARKHE_DOMAIN_EVIDENCE_VERIFYING_KEY_HEX")?;
    let control_plane_routes = control_plane::router(Arc::new(ControlPlaneEndpoint {
        admission: ControlPlaneAdmission {
            tenant_id: tenant_id.clone(),
            trust_store,
            min_policy_version,
            evidence: store.clone(),
            queue: dispatch_queue.clone(),
            telemetry_verifying_key,
        },
        token: token.clone(),
        actor: actor.clone(),
    }));
    let legacy_sync_enabled = matches!(
        env::var("ARKHE_LEGACY_SYNC_DISPATCH")
            .ok()
            .as_deref()
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("1") | Some("true")
    );
    let dispatch_pipeline = if legacy_sync_enabled {
        let initial_kill_switch_mode = match env::var("ARKHE_DISPATCH_INITIAL_MODE")
            .ok()
            .as_deref()
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("open") => PgInitialKillSwitchMode::Open,
            _ => PgInitialKillSwitchMode::Halted,
        };
        let dispatch_journal = Arc::new(
            PgDispatchJournal::connect(&dispatch_db_url, &tenant_id, initial_kill_switch_mode)
                .await
                .map_err(std::io::Error::other)?,
        );
        let dispatch_executor = Arc::new(
            ExecAdapterCapabilityExecutor::from_env_with_store(store.clone())
                .map_err(std::io::Error::other)?,
        );
        let dispatch_warden_socket = env::var(arkhe_kernel::warden_client::WARDEN_SOCKET_ENV)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(std::path::PathBuf::from)
            .ok_or_else(|| {
                std::io::Error::other(format!(
                    "FAIL_CLOSED: {} must be set when ARKHE_LEGACY_SYNC_DISPATCH is enabled",
                    arkhe_kernel::warden_client::WARDEN_SOCKET_ENV
                ))
            })?;
        let dispatch_warden_timeout_ms =
            env::var(arkhe_kernel::warden_client::WARDEN_TIMEOUT_MS_ENV)
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .filter(|&ms| ms > 0)
                .unwrap_or(arkhe_kernel::warden_client::DEFAULT_WARDEN_IPC_TIMEOUT_MS);
        let dispatch_warden: Arc<dyn arkhe_warden::WardenClient> =
            Arc::new(arkhe_warden::UnixSocketWardenClient::new(
                dispatch_warden_socket,
                std::time::Duration::from_millis(dispatch_warden_timeout_ms),
            ));
        let outbox_reconciliation = dispatch_executor.reconciliation_source();
        Arc::new(
            LiveDispatchPipeline::dual_rollout(
                tenant_id.clone(),
                dispatch_queue.clone(),
                dispatch_journal,
                dispatch_executor,
                dispatch_warden,
            )
            .with_outbox_reconciliation(outbox_reconciliation),
        )
    } else {
        Arc::new(LiveDispatchPipeline::async_daemon(
            tenant_id.clone(),
            dispatch_queue.clone(),
        ))
    };
    let cognition_bridge = PythonCognitionBridge::new(BridgeConfig::default());
    let formal_verifier = ConstitutionalLeanVerifier::from_env();

    let api_token_for_mount = token.clone();
    let actor_for_mount = actor.clone();
    let store_for_mount = store.clone();
    let capability_checker: Arc<dyn arkhe_kernel::CapabilityChecker> =
        Arc::new(UnixSocketCapabilityChecker::from_env());
    let mut gate = ContainmentGate::with_capability_gate(
        policy_resolver,
        capability_gate,
        EStopState::Nominal,
    )
    .with_constitutional_enforcer(arkhe_kernel::strict_constitutional_enforcer())
    .with_agi_gate_binding(AgiGateBinding::from_env_strict())
    .with_capability_checker(Arc::clone(&capability_checker));
    if let Some(vk) = telemetry_verifying_key {
        gate = gate.with_telemetry_verifying_key(vk);
    }
    if let Some(vk) = domain_evidence_verifying_key {
        gate = gate.with_domain_evidence_verifying_key(vk);
    }
    let allow_static_dev_token = matches!(
        env::var("ARKHE_ALLOW_STATIC_DEV_TOKEN")
            .ok()
            .as_deref()
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("1") | Some("true")
    );
    let delegation_key = env::var("ARKHE_RUNTIME_DELEGATION_KEY")
        .ok()
        .map(|v| v.trim().as_bytes().to_vec())
        .filter(|b| !b.is_empty());
    let federation = FederationConfig::from_env(&tenant_id)
        .map_err(std::io::Error::other)?
        .map(|cfg| FederationCoordinator::try_new_production(cfg, None))
        .transpose()
        .map_err(std::io::Error::other)?;
    let (quarantine_shutdown_tx, quarantine_shutdown_rx) = tokio::sync::watch::channel(false);
    let quarantine_server = if let Some(ref coord) = federation {
        let prewarm = coord.prewarm_hub_clients().await;
        let spawned = coord
            .spawn_quarantine_grpc_server(quarantine_shutdown_rx)
            .await
            .map_err(std::io::Error::other)?;
        if let Some((q_addr, _)) = &spawned {
            tracing::info!(
                tenant = %tenant_id,
                quarantine_listen = %q_addr,
                "FederationQuarantineServiceServer mTLS listening"
            );
        }
        let fleet_ood_cfg = coord.config().fleet_ood_reporter.as_ref();
        let fleet_ood_policy_id =
            fleet_ood_cfg.map(|cfg| format!("0x{}", hex::encode(cfg.policy_id)));
        let fleet_ood_registry_address = fleet_ood_cfg.map(|cfg| cfg.registry_address.as_str());
        tracing::info!(
            tenant = %tenant_id,
            audit_path = ?coord.config().correlated_audit_path,
            total_endpoints = prewarm.total_endpoints,
            warmed_endpoints = prewarm.warmed_endpoints,
            failed_endpoints = prewarm.failed_endpoints.len(),
            seam_s7_enabled = coord.config().seam_s7.is_some(),
            seam_s7_strict = coord.config().seam_s7.as_ref().is_some_and(|s| s.strict),
            fleet_ood_reporter_enabled = fleet_ood_cfg.is_some(),
            fleet_ood_reporter_strict = fleet_ood_cfg.is_some_and(|cfg| cfg.strict),
            fleet_ood_policy_id = ?fleet_ood_policy_id,
            fleet_ood_registry_address = ?fleet_ood_registry_address,
            "mTLS gRPC federation coordinator initialized fail-closed with durable NDJSON audit, Seam S7 publisher wiring, FleetOodDemotionReporter wiring, and FleetEmergentEffectAggregator"
        );
        spawned
    } else {
        None
    };
    #[cfg(feature = "cognition-full")]
    let trusted_evaluator_keys =
        arkhe_runtime::cognition_orchestrator::load_shadow_rsi_evaluator_pubkeys_from_env()
            .map_err(std::io::Error::other)?;
    #[cfg(not(feature = "cognition-full"))]
    let trusted_evaluator_keys = std::collections::HashMap::new();
    let acal_monitor = Arc::new(arkhe_runtime::acal_monitor::AcalMonitorService::new());
    let jti_replay_cache = Arc::new(arkhe_runtime::http_auth::JtiReplayCache::default());
    let fencing_epoch_guard = Arc::new(arkhe_runtime::http_auth::FencingEpochGuard::default());
    #[cfg(feature = "cognition-full")]
    let cognitive_surface = {
        use arkhe_runtime::{
            acal_monitor::AcalMonitor,
            calibration::CalibrationProjectionService,
            cognition_orchestrator::{CognitiveHttpMode, CognitiveHttpSurface},
            http_auth::HttpAuthPolicy,
        };

        let mode = CognitiveHttpMode::from_env().map_err(std::io::Error::other)?;
        match mode {
            CognitiveHttpMode::Disabled => {
                tracing::warn!(
                    "ARKHE_COGNITION_HTTP_MODE=disabled: superfície HTTP cognitiva e de calibração desabilitada"
                );
                None
            }
            CognitiveHttpMode::Enabled => {
                let (cognition_policy_resolver, _) =
                    load_runtime_policy_from_env().map_err(std::io::Error::other)?;
                let cognition_capability_gate =
                    load_capability_gate_from_env().map_err(std::io::Error::other)?;
                let mut cognition_gate = ContainmentGate::with_capability_gate(
                    cognition_policy_resolver,
                    cognition_capability_gate,
                    EStopState::Nominal,
                )
                .with_constitutional_enforcer(arkhe_kernel::strict_constitutional_enforcer())
                .with_agi_gate_binding(AgiGateBinding::from_env_strict())
                .with_capability_checker(Arc::clone(&capability_checker));
                if let Some(vk) = telemetry_verifying_key {
                    cognition_gate = cognition_gate.with_telemetry_verifying_key(vk);
                }
                if let Some(vk) = domain_evidence_verifying_key {
                    cognition_gate = cognition_gate.with_domain_evidence_verifying_key(vk);
                }
                let calibration_service = Arc::new(
                    CalibrationProjectionService::new(
                        Arc::clone(&store),
                        arkhe_world_model::DEFAULT_MINIMUM_SAMPLES,
                    )
                    .map_err(|e| std::io::Error::other(e.to_string()))?,
                );
                let surface = CognitiveHttpSurface::try_from_state_with_runtime_deps(
                    mode,
                    Some(calibration_service),
                    cognition_gate,
                    Arc::clone(&store),
                    HttpAuthPolicy {
                        delegation_key: delegation_key.clone(),
                        static_dev_token: token.clone(),
                        static_dev_actor: actor.clone(),
                        allow_static_dev_token,
                        jti_replay_cache: Arc::clone(&jti_replay_cache),
                        fencing_epoch_guard: Arc::clone(&fencing_epoch_guard),
                    },
                    trusted_evaluator_keys.clone(),
                    Some(Arc::clone(&acal_monitor) as Arc<dyn AcalMonitor>),
                )
                .map_err(std::io::Error::other)?
                .map(Arc::new);
                if surface.is_some() {
                    tracing::info!(
                        "mounted /v1/cognition/* and /v1/calibration/* via CognitiveHttpSurface (ARKHE_COGNITION_HTTP_MODE=enabled)"
                    );
                }
                surface
            }
        }
    };
    let state = Arc::new(LiveState {
        runtime: Runtime { gate },
        store,
        policy,
        token,
        actor,
        delegation_key,
        allow_static_dev_token,
        retention: retention_policy,
        dispatch: Some(dispatch_pipeline),
        cognition_bridge: Some(cognition_bridge),
        formal_verifier: Some(formal_verifier),
        telemetry_verifying_key,
        domain_evidence_verifying_key,
        latest_formal_state: Arc::new(std::sync::Mutex::new(None)),
        federation,
        jti_replay_cache,
        fencing_epoch_guard,
        #[cfg(feature = "cognition-full")]
        cognitive_surface,
        #[cfg(feature = "cognition-full")]
        calibration: None,
        #[cfg(feature = "cognition-full")]
        cognition_orchestrator: None,
        trusted_evaluator_keys,
        acal_monitor,
        agi_protocol_verifier: Some(Arc::new(
            arkhe_runtime_client::StatefulAgiProtocolVerifier::new(),
        )),
    });
    let app = build_router(state).merge(control_plane_routes);

    let app = match build_ap2_role_router_from_env(&api_token_for_mount)
        .map_err(std::io::Error::other)?
    {
        Some((role_url, ap2_router)) => {
            tracing::info!(upstream = %role_url, "mounted /v1/ap2/* role connector proxy");
            app.merge(ap2_router)
        }
        None => {
            tracing::warn!(
                "ARKHE_AP2_POLICY=disabled: /v1/ap2/* routes explicitly disabled by operator"
            );
            app
        }
    };

    #[cfg(feature = "sqlite-activation")]
    let mut mounted_swap_state: Option<
        Arc<arkhe_runtime::solana_swap_gateway::SolanaSwapGatewayState>,
    > = None;
    #[cfg(feature = "sqlite-activation")]
    let app = match arkhe_runtime::solana_swap_gateway::build_router_from_env(&api_token_for_mount)
        .map_err(std::io::Error::other)?
    {
        Some((swap_state, swap_router)) => {
            tracing::info!(
                policy_digest = %swap_state.policy_digest_hex(),
                "mounted /v1/solana/swap/* gateway"
            );
            mounted_swap_state = Some(swap_state);
            app.merge(swap_router)
        }
        None => app,
    };

    #[cfg(all(feature = "sqlite-activation", feature = "sqlite-dispatch"))]
    let mut mounted_gov_state: Option<
        Arc<arkhe_runtime::governed_gateway::GovernedGatewayState>,
    > = None;
    #[cfg(all(feature = "sqlite-activation", feature = "sqlite-dispatch"))]
    let mut mirror_worker: Option<(
        tokio::sync::watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
    )> = None;
    #[cfg(all(feature = "sqlite-activation", feature = "sqlite-dispatch"))]
    let app = match arkhe_runtime::governed_gateway::build_router_from_env(
        &api_token_for_mount,
        &actor_for_mount,
        Some(Arc::clone(&store_for_mount) as Arc<dyn arkhe_core::evidence::EvidenceCommitter>),
        store_for_mount as Arc<dyn arkhe_core::evidence::EvidenceReader>,
    )
    .map_err(std::io::Error::other)?
    {
        Some((gov_state, gov_router)) => {
            tracing::info!(
                kill_switch_engaged = gov_state.is_kill_switch_engaged().unwrap_or(true),
                "Mounted /v1/governed/* single-node SQLite gateway (OS process isolation remains a deployment obligation)"
            );
            let (mirror_shutdown_tx, mirror_shutdown_rx) = tokio::sync::watch::channel(false);
            let worker_handle = arkhe_runtime::governed_gateway::spawn_mirror_replay_worker(
                Arc::clone(&gov_state),
                mirror_shutdown_rx,
            );
            mirror_worker = Some((mirror_shutdown_tx, worker_handle));
            mounted_gov_state = Some(gov_state);
            app.merge(gov_router)
        }
        None => app,
    };
    #[cfg(not(all(feature = "sqlite-activation", feature = "sqlite-dispatch")))]
    let _ = (&actor_for_mount, &store_for_mount);
    #[cfg(not(feature = "sqlite-activation"))]
    let _ = api_token_for_mount;

    let app = arkhe_telemetry::http::trace_layer(app);
    let listener = tokio::net::TcpListener::bind(resolve_listen_addr()).await?;
    tracing::info!(
        listen = %listener.local_addr()?,
        service = "arkhe-runtime",
        "Arkhe runtime listening"
    );
    let serve_res = axum::serve(listener, app)
        .with_graceful_shutdown(arkhe_telemetry::shutdown_signal())
        .await;
    let _ = quarantine_shutdown_tx.send(true);
    if let Some((_, mut q_handle)) = quarantine_server {
        if tokio::time::timeout(std::time::Duration::from_secs(5), &mut q_handle)
            .await
            .is_err()
        {
            tracing::warn!("quarantine gRPC server did not exit within timeout; aborting");
            q_handle.abort();
            let _ = q_handle.await;
        }
    }
    shutdown_mounted_gateways(
        #[cfg(all(feature = "sqlite-activation", feature = "sqlite-dispatch"))]
        mirror_worker,
        #[cfg(all(feature = "sqlite-activation", feature = "sqlite-dispatch"))]
        mounted_gov_state,
        #[cfg(feature = "sqlite-activation")]
        mounted_swap_state,
        std::time::Duration::from_secs(5),
    )
    .await;
    telemetry.shutdown().await;
    serve_res?;
    Ok(())
}

async fn shutdown_mounted_gateways(
    #[cfg(all(feature = "sqlite-activation", feature = "sqlite-dispatch"))] mirror_worker: Option<
        (
            tokio::sync::watch::Sender<bool>,
            tokio::task::JoinHandle<()>,
        ),
    >,
    #[cfg(all(feature = "sqlite-activation", feature = "sqlite-dispatch"))]
    mounted_gov_state: Option<Arc<arkhe_runtime::governed_gateway::GovernedGatewayState>>,
    #[cfg(feature = "sqlite-activation")] mounted_swap_state: Option<
        Arc<arkhe_runtime::solana_swap_gateway::SolanaSwapGatewayState>,
    >,
    #[allow(unused_variables)] mirror_timeout: std::time::Duration,
) {
    #[cfg(all(feature = "sqlite-activation", feature = "sqlite-dispatch"))]
    {
        if let Some((shutdown_tx, mut handle)) = mirror_worker {
            let _ = shutdown_tx.send(true);
            if tokio::time::timeout(mirror_timeout, &mut handle)
                .await
                .is_err()
            {
                tracing::warn!("mirror replay worker did not exit within timeout; aborting");
                handle.abort();
                let _ = handle.await;
            }
        }
        if let Some(gov_state) = mounted_gov_state {
            gov_state.shutdown().await;
        }
    }
    #[cfg(feature = "sqlite-activation")]
    if let Some(swap_state) = mounted_swap_state {
        swap_state.shutdown().await;
    }
}

#[cfg(all(test, feature = "sqlite-activation", feature = "sqlite-dispatch"))]
mod shutdown_tests {
    use super::shutdown_mounted_gateways;
    use arkhe_core::{
        evidence::{EvidenceCommitter, EvidenceEnvelope},
        Digest32,
    };
    use arkhe_governance::policy_bundle::TrustStore;
    use arkhe_kernel::{
        activation_sqlite::SqliteActivationStore, solana_swap_sqlite::SqliteSolanaSwapStore,
    };
    use arkhe_runtime::{
        governed_gateway::{spawn_mirror_replay_worker, GovernedGatewayState},
        solana_swap_gateway::SolanaSwapGatewayState,
    };
    use arkhe_verify_core::solana_swap::SolanaSwapPolicy;
    use ed25519_dalek::SigningKey;
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::Notify;

    struct SlowMirrorCommitter {
        started: Arc<Notify>,
        completed: Arc<AtomicBool>,
    }

    #[async_trait::async_trait]
    impl EvidenceCommitter for SlowMirrorCommitter {
        async fn append_verified(&self, envelope: EvidenceEnvelope) -> Result<Digest32, String> {
            self.started.notify_one();
            tokio::time::sleep(Duration::from_millis(120)).await;
            self.completed.store(true, Ordering::SeqCst);
            Ok(envelope.record_hash)
        }
    }

    fn temp_dir(prefix: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "arkhe-main-shutdown-{prefix}-{}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn wal_len_or_zero(db_path: &std::path::Path) -> u64 {
        let mut os = db_path.as_os_str().to_os_string();
        os.push("-wal");
        let wal = PathBuf::from(os);
        if wal.exists() {
            std::fs::metadata(&wal).expect("stat wal").len()
        } else {
            0
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_mounted_gateways_waits_for_active_mirror_replay_before_closing_gateways() {
        let dir = temp_dir("sequence");
        let gov_db = dir.join("governed.sqlite");
        let swap_db = dir.join("swap.sqlite");

        // Enqueue one pending mirror envelope before opening GovernedGatewayState.
        let mut gov_store = SqliteActivationStore::open(&gov_db, 5_000).expect("open gov db");
        let env = EvidenceEnvelope {
            record_hash: Digest32([0x42; 32]),
            kind: "arkhe/governed-execution-receipt/v1".into(),
            subject: Digest32([0x43; 32]),
            payload_digest: Digest32([0x44; 32]),
            policy_digest: None,
            causal_parents: vec![],
        };
        gov_store
            .enqueue_mirror_envelope(
                &env.record_hash.0,
                &env.kind,
                &serde_json::to_string(&env).unwrap(),
                r#"{"test":"mirror"}"#,
                1_796_000_000,
            )
            .expect("enqueue mirror");

        let started = Arc::new(Notify::new());
        let completed = Arc::new(AtomicBool::new(false));
        let committer = Arc::new(SlowMirrorCommitter {
            started: Arc::clone(&started),
            completed: Arc::clone(&completed),
        });

        let evidence_reader: Arc<dyn arkhe_core::evidence::EvidenceReader> =
            Arc::new(arkhe_wormgraph::WormGraph::new());
        let warden: Arc<dyn arkhe_warden::WardenClient> = Arc::new(
            arkhe_warden::UnixSocketWardenClient::with_default_timeout(dir.join("warden.sock")),
        );
        let gov_state = Arc::new(
            GovernedGatewayState::new(
                gov_store,
                "main-shutdown-token-0123456789abcdef",
                "main-shutdown-actor",
                TrustStore::new(),
                TrustStore::new(),
                "rcpt-k1",
                SigningKey::from_bytes(&[11; 32]),
                "ckpt-k1",
                SigningKey::from_bytes(&[12; 32]),
                Arc::new(|| 1_796_000_000),
                Arc::new(|_, _| Ok(b"ok".to_vec())),
                evidence_reader,
                warden,
            )
            .with_evidence_mirror(committer),
        );

        let swap_store = SqliteSolanaSwapStore::open(&swap_db).expect("open swap db");
        let swap_policy = SolanaSwapPolicy {
            policy_id: "main-shutdown-swap-policy".into(),
            network: "solana-mainnet-beta".into(),
            genesis_hash: None,
            taker: "11111111111111111111111111111111".into(),
            taker_input_token_account: "11111111111111111111111111111111".into(),
            authorized_recipient: "11111111111111111111111111111111".into(),
            authorized_destination_token_account: "11111111111111111111111111111111".into(),
            input_mint: "11111111111111111111111111111111".into(),
            output_mint: "11111111111111111111111111111111".into(),
            max_input_asset_debit: "100".into(),
            max_sol_ancillary_debit: "100".into(),
            max_total_sol_debit: None,
            min_output_net_credit: "1".into(),
            trusted_alt_attester_keys: BTreeMap::new(),
            covered_swap_programs: BTreeMap::new(),
            trusted_swap_guard_program: None,
        };
        let swap_state = Arc::new(SolanaSwapGatewayState::new(
            swap_store,
            "main-shutdown-token-0123456789abcdef",
            swap_policy,
            BTreeMap::new(),
            "auth-k1",
            SigningKey::from_bytes(&[21; 32]),
            "rcpt-k1",
            SigningKey::from_bytes(&[22; 32]),
            "ckpt-k1",
            SigningKey::from_bytes(&[23; 32]),
            Arc::new(|| 1_796_000_000),
        ));

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let worker_handle = spawn_mirror_replay_worker(Arc::clone(&gov_state), shutdown_rx);

        // Wait until the mirror replay worker has started an active replay pass.
        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .expect("mirror replay worker must start active pass");

        // Trigger coordinated shutdown while the replay pass is in flight.
        shutdown_mounted_gateways(
            Some((shutdown_tx, worker_handle)),
            Some(Arc::clone(&gov_state)),
            Some(Arc::clone(&swap_state)),
            Duration::from_secs(5),
        )
        .await;

        assert!(
            completed.load(Ordering::SeqCst),
            "active mirror replay pass must finish before worker exits"
        );
        // If gov_state.shutdown() had raced ahead of mirror_worker, marking the mirror
        // envelope as committed would have failed and pending_mirror_count would still be 1.
        let reopened_gov = SqliteActivationStore::open(&gov_db, 5_000).expect("reopen gov db");
        assert_eq!(
            reopened_gov.pending_mirror_count().expect("mirror count"),
            0,
            "mirror commit must be persisted before governed writer shuts down"
        );
        drop(reopened_gov);

        assert_eq!(
            wal_len_or_zero(&gov_db),
            0,
            "governed WAL must be truncated"
        );
        assert_eq!(wal_len_or_zero(&swap_db), 0, "swap WAL must be truncated");

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod probe_readyz_tests {
    use super::{probe_readyz, resolve_probe_addr, MAX_PROBE_RESPONSE_BYTES};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn resolve_probe_addr_maps_wildcards_to_loopback() {
        assert_eq!(resolve_probe_addr("0.0.0.0:8080"), "127.0.0.1:8080");
        assert_eq!(resolve_probe_addr("[::]:8788"), "[::1]:8788");
        assert_eq!(resolve_probe_addr(":::8788"), "[::1]:8788");
        assert_eq!(resolve_probe_addr("127.0.0.1:8788"), "127.0.0.1:8788");
    }

    async fn spawn_mock_readyz_server(response: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock readyz listener");
        let addr = listener.local_addr().expect("local addr").to_string();
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut req_buf = [0u8; 512];
                let _ = socket.read(&mut req_buf).await;
                let _ = socket.write_all(&response).await;
                let _ = socket.shutdown().await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn probe_readyz_succeeds_on_http_200_and_fails_closed_on_503_or_oversize() {
        let ok_addr = spawn_mock_readyz_server(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"ready\":true}"
                .to_vec(),
        )
        .await;
        probe_readyz(&ok_addr)
            .await
            .expect("probe_readyz deve aceitar HTTP 200");

        let unready_addr = spawn_mock_readyz_server(
            b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n{\"ready\":false}"
                .to_vec(),
        )
        .await;
        let err = probe_readyz(&unready_addr)
            .await
            .expect_err("probe_readyz deve falhar fechado para HTTP 503");
        assert!(
            err.contains("503"),
            "mensagem de erro deve reportar status inválido: {err}"
        );

        let mut oversized = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
        oversized.resize(MAX_PROBE_RESPONSE_BYTES as usize + 64, b'a');
        let oversized_addr = spawn_mock_readyz_server(oversized).await;
        let err = probe_readyz(&oversized_addr)
            .await
            .expect_err("probe_readyz deve rejeitar resposta acima do limite de 64 KiB");
        assert!(
            err.contains("limite máximo"),
            "mensagem de erro deve indicar limite de tamanho: {err}"
        );
    }

    #[tokio::test]
    async fn probe_readyz_fails_closed_when_listener_unreachable() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral port");
        let addr = listener.local_addr().expect("local addr").to_string();
        drop(listener);

        let err = probe_readyz(&addr)
            .await
            .expect_err("probe_readyz deve falhar fechado em porta sem listener");
        assert!(
            err.contains("falha ao conectar"),
            "mensagem de erro inesperada: {err}"
        );
    }
}

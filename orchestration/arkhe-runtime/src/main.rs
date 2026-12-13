use arkhe_cognition_bridge::{BridgeConfig, PythonCognitionBridge};
use arkhe_core::CanonicalEncode;
use arkhe_kernel::{
    kill_switch_model::EStopState, AgiGateBinding, ContainmentGate, UnixSocketCapabilityChecker,
};
use arkhe_runtime::{
    ap2_role_connector::{build_required_ap2_role_router_from_env, is_ap2_required_from_env},
    control_plane::{
        self, load_trust_store_from_json, ControlPlaneAdmission, ControlPlaneEndpoint,
        PgBrokerDispatchEnqueue,
    },
    exec_dispatch::ExecAdapterCapabilityExecutor,
    lean_bridge::ConstitutionalLeanVerifier,
    pg_broker::{PgDispatchJournal, PgInitialKillSwitchMode},
    policy::{load_capability_gate_from_env, load_runtime_policy_from_env},
    server::{build_router, LiveDispatchPipeline, LiveState},
    telemetry::init_json_logging,
    Runtime,
};
use arkhe_verify_core::absence::ExpectationSpec;
use arkhe_wormgraph::{
    absence::audit_and_record, postgres::PgWormGraph, retention::RetentionPolicy,
};
use serde_json::{json, Value};
use std::{env, sync::Arc};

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

#[allow(dead_code)]
fn env_flag_true(name: &str) -> bool {
    env::var(name)
        .ok()
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if env::args().nth(1).as_deref() == Some("migrate") {
        init_json_logging("info,arkhe_runtime=info");
        PgWormGraph::migrate(&env::var("DATABASE_URL")?)
            .await
            .map_err(std::io::Error::other)?;
        tracing::info!(
            service = "arkhe-runtime",
            "arkhe-sql migrations applied and checksums verified"
        );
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

    let telemetry = arkhe_runtime::telemetry::init("arkhe-runtime")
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
            load_trust_store_from_json(&raw).map_err(std::io::Error::other)?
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
    let control_plane_routes = control_plane::router(Arc::new(ControlPlaneEndpoint {
        admission: ControlPlaneAdmission {
            tenant_id: tenant_id.clone(),
            trust_store,
            min_policy_version,
            evidence: store.clone(),
            queue: dispatch_queue.clone(),
        },
        token: token.clone(),
        actor: actor.clone(),
    }));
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
    let dispatch_pipeline = Arc::new(LiveDispatchPipeline {
        journal: dispatch_journal,
        executor: dispatch_executor,
    });
    let cognition_bridge = PythonCognitionBridge::new(BridgeConfig::default());
    let formal_verifier = ConstitutionalLeanVerifier::from_env();
    let telemetry_verifying_key = match env::var("ARKHE_TELEMETRY_VERIFYING_KEY_HEX") {
        Ok(raw) if !raw.trim().is_empty() => {
            let bytes = hex::decode(raw.trim()).map_err(std::io::Error::other)?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| "ARKHE_TELEMETRY_VERIFYING_KEY_HEX must be 32 bytes")?;
            Some(
                ed25519_dalek::VerifyingKey::from_bytes(&arr)
                    .map_err(|e| format!("invalid ARKHE_TELEMETRY_VERIFYING_KEY_HEX: {e}"))?,
            )
        }
        _ => None,
    };

    let api_token_for_mount = token.clone();
    let actor_for_mount = actor.clone();
    let store_for_mount = store.clone();
    let capability_checker = Arc::new(UnixSocketCapabilityChecker::from_env());
    let state = Arc::new(LiveState {
        runtime: Runtime {
            gate: ContainmentGate::with_capability_gate(
                policy_resolver,
                capability_gate,
                EStopState::Nominal,
            )
            .with_agi_gate_binding(AgiGateBinding::from_env_strict())
            .with_capability_checker(capability_checker),
        },
        store,
        policy,
        token,
        actor,
        retention: retention_policy,
        dispatch: Some(dispatch_pipeline),
        cognition_bridge: Some(cognition_bridge),
        formal_verifier: Some(formal_verifier),
        telemetry_verifying_key,
        latest_formal_state: Arc::new(std::sync::Mutex::new(None)),
        federation: None,
    });
    let app = build_router(state).merge(control_plane_routes);

    let ap2_required = is_ap2_required_from_env();
    let app = match build_required_ap2_role_router_from_env(&api_token_for_mount, ap2_required)
        .map_err(std::io::Error::other)?
    {
        Some((role_url, ap2_router)) => {
            tracing::info!(upstream = %role_url, "Mounted /v1/ap2/* role connector proxy");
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
                "Mounted /v1/solana/swap/* gateway"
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
    let mut mirror_worker: Option<tokio::task::JoinHandle<()>> = None;
    #[cfg(all(feature = "sqlite-activation", feature = "sqlite-dispatch"))]
    let app = match arkhe_runtime::governed_gateway::build_router_from_env(
        &api_token_for_mount,
        &actor_for_mount,
        Some(store_for_mount as Arc<dyn arkhe_core::evidence::EvidenceCommitter>),
    )
    .map_err(std::io::Error::other)?
    {
        Some((gov_state, gov_router)) => {
            tracing::info!(
                kill_switch_engaged = gov_state.is_kill_switch_engaged().unwrap_or(true),
                "Mounted /v1/governed/* single-node SQLite gateway"
            );
            mirror_worker = Some(arkhe_runtime::governed_gateway::spawn_mirror_replay_worker(
                Arc::clone(&gov_state),
            ));
            mounted_gov_state = Some(gov_state);
            app.merge(gov_router)
        }
        None => app,
    };
    #[cfg(not(all(feature = "sqlite-activation", feature = "sqlite-dispatch")))]
    let _ = (&actor_for_mount, &store_for_mount);
    #[cfg(not(feature = "sqlite-activation"))]
    let _ = api_token_for_mount;

    let app = arkhe_runtime::telemetry::instrument_http(app);
    let listener = tokio::net::TcpListener::bind(
        env::var("ARKHE_LISTEN").unwrap_or_else(|_| "127.0.0.1:8788".into()),
    )
    .await?;
    tracing::info!(
        listen = %listener.local_addr()?,
        service = "arkhe-runtime",
        "Arkhe runtime listening"
    );
    let serve_res = axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await;
    #[cfg(all(feature = "sqlite-activation", feature = "sqlite-dispatch"))]
    {
        if let Some(h) = mirror_worker {
            h.abort();
        }
        if let Some(gov_state) = mounted_gov_state {
            gov_state.shutdown().await;
        }
    }
    #[cfg(feature = "sqlite-activation")]
    if let Some(swap_state) = mounted_swap_state {
        swap_state.shutdown().await;
    }
    if let Some(guard) = telemetry {
        let _ = tokio::task::spawn_blocking(move || guard.shutdown()).await;
    }
    serve_res?;
    Ok(())
}

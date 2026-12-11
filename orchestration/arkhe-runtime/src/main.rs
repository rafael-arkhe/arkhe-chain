use arkhe_core::CanonicalEncode;
use arkhe_kernel::ContainmentGate;
use arkhe_runtime::{
    policy::load_runtime_policy_from_env,
    server::{build_router, LiveState},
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

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if env::args().nth(1).as_deref() == Some("migrate") {
        PgWormGraph::migrate(&env::var("DATABASE_URL")?)
            .await
            .map_err(std::io::Error::other)?;
        println!("arkhe-sql migrations applied and checksums verified");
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

    // Fail closed at startup unless a valid signed policy bundle and non-empty
    // TrustStore are configured (SignaturePolicy::Required), optionally wrapped
    // with AuthenticatedResolver when an authenticated policy profile is set.
    let (policy_resolver, policy) =
        load_runtime_policy_from_env().map_err(std::io::Error::other)?;

    let store = Arc::new(
        PgWormGraph::connect(&env::var("DATABASE_URL")?, &env::var("ARKHE_TENANT_ID")?)
            .await
            .map_err(std::io::Error::other)?,
    );

    let api_token_for_mount = token.clone();
    let state = Arc::new(LiveState {
        runtime: Runtime {
            gate: ContainmentGate::new(policy_resolver),
        },
        store,
        policy,
        token,
        actor,
        retention: retention_policy,
        dispatch: None,
    });
    let app = build_router(state);

    #[cfg(feature = "sqlite-activation")]
    let app = match arkhe_runtime::solana_swap_gateway::build_router_from_env(&api_token_for_mount)
        .map_err(std::io::Error::other)?
    {
        Some((swap_state, swap_router)) => {
            println!(
                "Mounted /v1/solana/swap/* gateway (policyDigest={})",
                swap_state.policy_digest_hex()
            );
            app.merge(swap_router)
        }
        None => app,
    };
    #[cfg(not(feature = "sqlite-activation"))]
    let _ = api_token_for_mount;

    let listener = tokio::net::TcpListener::bind(
        env::var("ARKHE_LISTEN").unwrap_or_else(|_| "127.0.0.1:8788".into()),
    )
    .await?;
    println!("Arkhe runtime listening on {}", listener.local_addr()?);
    axum::serve(listener, app).await?;
    Ok(())
}

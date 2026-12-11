//! Dedicated host-side CapabilityBroker service binary (`arkhe-broker`).
//!
//! Coordinates multi-node payment reservations, atomic closed-mandate + nonce
//! consumption, and global kill-switch state through PostgreSQL (`PgDispatchJournal`)
//! alongside `PgWormGraph` evidence storage, while isolating payment provider
//! credentials outside agent sandboxes.
use arkhe_core::{
    formal_proof::{FormalPredicate, PaymentPolicy},
    work::WorkIntent,
    Digest32,
};
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_runtime::{
    broker_service::{
        build_broker, router, BrokerServiceState, HostPaymentConfig, HostPaymentExecutor,
    },
    pg_broker::{PgDispatchJournal, PgInitialKillSwitchMode},
};
use arkhe_wormgraph::postgres::PgWormGraph;
use std::{env, sync::Arc};
use tokio::sync::Mutex;

#[derive(Clone)]
struct PaymentPolicyResolver {
    payment_policy: PaymentPolicy,
    expected_policy_digest: Digest32,
}

impl PolicyResolver for PaymentPolicyResolver {
    fn required_formal_predicate(
        &self,
        _intent: &WorkIntent,
        policy: &PolicyBinding,
    ) -> Option<FormalPredicate> {
        if policy.policy_digest == self.expected_policy_digest {
            Some(FormalPredicate::PaymentMandate(self.payment_policy.clone()))
        } else {
            None
        }
    }

    fn resolve(&self, _intent: &WorkIntent, policy: &PolicyBinding) -> PolicyVerdict {
        if policy.policy_digest == self.expected_policy_digest {
            PolicyVerdict::Allow
        } else {
            PolicyVerdict::Deny("broker policy digest mismatch".into())
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let database_url = env::var("DATABASE_URL")?;
    let tenant_id = env::var("ARKHE_TENANT_ID")?;
    let api_token = env::var("ARKHE_BROKER_API_TOKEN")?;
    if api_token.len() < 32 {
        return Err("ARKHE_BROKER_API_TOKEN must contain at least 32 bytes".into());
    }
    let admin_token = env::var("ARKHE_BROKER_ADMIN_TOKEN")?;
    if admin_token.len() < 32 {
        return Err("ARKHE_BROKER_ADMIN_TOKEN must contain at least 32 bytes".into());
    }
    let policy_path = env::var("ARKHE_BROKER_PAYMENT_POLICY_PATH")?;
    let policy_bytes = std::fs::read(&policy_path)?;
    let payment_policy: PaymentPolicy = serde_json::from_slice(&policy_bytes)?;
    let policy_digest = Digest32::blake3(b"AKG:BROKER:PAYMENT-POLICY:v1\0", &policy_bytes);
    let policy = PolicyBinding {
        policy_id: env::var("ARKHE_BROKER_POLICY_ID")
            .unwrap_or_else(|_| "arkhe-pg-payment-broker-v1".into()),
        version: 1,
        policy_digest,
    };

    let initial_mode = match env::var("ARKHE_BROKER_INITIAL_KILL_SWITCH")
        .unwrap_or_else(|_| "halted".into())
        .as_str()
    {
        "halted" => PgInitialKillSwitchMode::Halted,
        "open" => PgInitialKillSwitchMode::Open,
        other => {
            return Err(format!("invalid ARKHE_BROKER_INITIAL_KILL_SWITCH: {other}").into());
        }
    };

    let evidence = Arc::new(
        PgWormGraph::connect(&database_url, &tenant_id)
            .await
            .map_err(std::io::Error::other)?,
    );
    let journal = PgDispatchJournal::connect(&database_url, &tenant_id, initial_mode)
        .await
        .map_err(std::io::Error::other)?;
    let journal_admin = Arc::new(
        PgDispatchJournal::from_pool(journal.pool().clone(), &tenant_id, initial_mode)
            .await
            .map_err(std::io::Error::other)?,
    );

    let provider_config = HostPaymentConfig::from_env().map_err(std::io::Error::other)?;
    let executor = HostPaymentExecutor::new(provider_config).map_err(std::io::Error::other)?;
    let resolver = PaymentPolicyResolver {
        payment_policy,
        expected_policy_digest: policy_digest,
    };
    let broker = build_broker(resolver, journal, executor);

    let state = Arc::new(BrokerServiceState {
        broker: Mutex::new(broker),
        journal_admin,
        evidence,
        policy,
        api_token,
        admin_token,
    });
    let app = router(state);
    let listen = env::var("ARKHE_BROKER_LISTEN").unwrap_or_else(|_| "127.0.0.1:8790".into());
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    println!("Arkhe broker listening on {}", listener.local_addr()?);
    axum::serve(listener, app).await?;
    Ok(())
}

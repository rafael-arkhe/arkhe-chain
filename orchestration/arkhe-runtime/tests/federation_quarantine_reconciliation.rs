//! Teste de integração consumidor do acoplamento entre `EffectLedgerState` durável (WAL + `fsync`)
//! e o fan-out de quarentena L10 em `FederationCoordinator`.
//!
//! Valida:
//! 1. Falha parcial de 1 de 2 peers durante `report_coherence` grava `ReconciliationRequired`
//!    com `pending_peer_hub_ids` duravelmente em disco (`fsync`), mantém a quarentena local
//!    ativa e bloqueia `/readyz` (`503 Service Unavailable`).
//! 2. Após reinício completo do `FederationCoordinator`, a entrada `ReconciliationRequired`
//!    é recarregada em modo fail-closed bloqueando novas emissões de `AuthorityToken`
//!    (`FederationError::NetworkQuarantined`) e mantendo `/readyz` em `503`.
//! 3. Quando o peer faltante retorna e `reconcile_pending_quarantines()` confirma `QuarantineAck`
//!    assinado, a entrada transita `ReconciliationRequired -> Commit` e `/readyz` retorna `200 OK`.

use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope as CoreEvidenceEnvelope},
    work::WorkIntent as CoreWorkIntent,
    Digest32,
};
use arkhe_federation_proto::{
    sign_coherence_report, sign_work_intent, CoherenceReport, FederationQuarantineServiceClient,
    MtlsMaterials, OodHoldState, WorkIntent, PROTOCOL_VERSION,
};
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_health::{HealthRegistry, SyncHealthCheck};
use arkhe_kernel::{
    broker::AsyncCapabilityExecutor,
    host_telemetry::{HostRsiStepDeltaPayload, HostTelemetryPayload, SignedHostTelemetryBundle},
    ContainmentGate,
};
use arkhe_runtime::{
    effect_ledger::{EffectLedgerState, QuarantineLedgerError, QuarantineLedgerStore},
    emergent_aggregator::EmergentPolicyBudget,
    federation::{
        derive_quarantine_ledger_path, DurabilityProfile, FederationConfig, FederationCoordinator,
        FederationError, RegionalHubEndpoint, WalQuarantineLedgerStore,
    },
    readiness_barrier::{
        health_and_readyz_router, PostCrashReconciliationBarrier, PostCrashReconciliationSource,
        RuntimeReadinessGate, DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED,
    },
};
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
};
use ed25519_dalek::SigningKey;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair, SanType,
};
use serde_json::Value;
use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tonic::transport::Endpoint;
use tower::ServiceExt;

struct TestPki {
    ca_pem: Vec<u8>,
    issuer: Issuer<'static, KeyPair>,
}

impl TestPki {
    fn new() -> Self {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "arkhe-quarantine-reconciliation-ca");
        params.distinguished_name = dn;
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem().into_bytes();
        let issuer = Issuer::new(params, ca_key);
        Self { ca_pem, issuer }
    }

    fn issue(&self, dns_name: &str) -> MtlsMaterials {
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, dns_name);
        params.distinguished_name = dn;
        params.subject_alt_names = vec![
            SanType::DnsName(dns_name.try_into().unwrap()),
            SanType::DnsName("localhost".try_into().unwrap()),
        ];
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        MtlsMaterials {
            ca_cert_pem: self.ca_pem.clone(),
            cert_pem: cert.pem().into_bytes(),
            key_pem: key.serialize_pem().into_bytes(),
        }
    }
}

struct AllowAllPolicy;
impl PolicyResolver for AllowAllPolicy {
    fn resolve(&self, _intent: &CoreWorkIntent, _policy: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }
}

#[derive(Default)]
struct InMemoryEvidenceStore {
    envelopes: Mutex<Vec<CoreEvidenceEnvelope>>,
}

#[async_trait::async_trait]
impl EvidenceCommitter for InMemoryEvidenceStore {
    async fn append_verified(&self, envelope: CoreEvidenceEnvelope) -> Result<Digest32, String> {
        let hash = envelope.record_hash;
        self.envelopes.lock().unwrap().push(envelope);
        Ok(hash)
    }
}

struct CountingExecutor {
    calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl AsyncCapabilityExecutor for CountingExecutor {
    async fn execute(&self, _intent: &CoreWorkIntent) -> Result<Vec<u8>, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(b"unexpected-execution-under-quarantine".to_vec())
    }
}

fn signed_intent(gateway_key: &SigningKey) -> WorkIntent {
    let mut intent = WorkIntent {
        protocol_version: PROTOCOL_VERSION.into(),
        requested_by: "agent-l10-reconciliation".into(),
        intent_type: "DraftDocument".into(),
        target_digest: vec![0x11; 32],
        parameters_digest: vec![0x22; 32],
        context_refs: vec![],
        request_identity: vec![0x33; 32],
        claimed_created_at: 1_700_000_000,
        prompt: "reconciliation-guard-check".into(),
        canonical_digest: vec![],
        signer_public_key: vec![],
        signature: vec![],
        logical_clock: None,
        phi_c: None,
        declared_effect: None,
    };
    sign_work_intent(&mut intent, gateway_key);
    intent
}

fn signed_host_telemetry(
    intent: &WorkIntent,
    telemetry_sk: &SigningKey,
) -> SignedHostTelemetryBundle {
    let mut req_id = [0u8; 32];
    req_id.copy_from_slice(&intent.request_identity);
    let mut target = [0u8; 32];
    target.copy_from_slice(&intent.target_digest);
    let mut params = [0u8; 32];
    params.copy_from_slice(&intent.parameters_digest);
    let core_intent = CoreWorkIntent {
        requested_by: intent.requested_by.clone(),
        intent_type: arkhe_core::work::WorkIntentType::DraftDocument,
        target: Digest32(target),
        parameters_digest: Digest32(params),
        context: vec![],
        context_refs: vec![],
        request_identity: arkhe_core::work::RequestIdentity(Digest32(req_id)),
        claimed_created_at: intent.claimed_created_at,
    };
    let payload = HostTelemetryPayload {
        intent_digest: core_intent.digest(),
        prev_safety_e6: 950_000,
        prev_utility_e6: 900_000,
        prev_capability_e6: 840_000,
        prev_violations: 0,
        next_safety_e6: 950_000,
        next_utility_e6: 900_000,
        next_capability_e6: 920_000,
        next_violations: 0,
        perturbation_radius_e6: Some(25_000),
        rsi_step_delta: Some(HostRsiStepDeltaPayload {
            weight_norm_e6: 10_000_000,
            loss_before_e6: 500_000,
            loss_after_e6: 480_000,
            entropy_e6: 1_500_000,
            min_entropy_e6: 500_000,
            max_entropy_e6: 3_000_000,
            max_loss_delta_e6: 50_000,
        }),
        issued_at: 1_735_000_000,
    };
    SignedHostTelemetryBundle::sign(payload, telemetry_sk).expect("host telemetry bundle must sign")
}

async fn query_readyz(coord: Arc<FederationCoordinator>) -> (StatusCode, Value) {
    let health_registry = Arc::new(
        HealthRegistry::new("arkhe-runtime")
            .with_check(SyncHealthCheck::new("evidence_store", || true)),
    );
    let barrier = Arc::new(PostCrashReconciliationBarrier::new(
        coord as Arc<dyn PostCrashReconciliationSource>,
    ));
    let gate = Arc::new(RuntimeReadinessGate::new(health_registry, barrier));
    let app = health_and_readyz_router(gate);
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    (status, body)
}

fn reserve_unused_local_addr() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

fn build_peer_endpoint(
    hub_id: &str,
    region_id: &str,
    quarantine_addr: SocketAddr,
    hub_key: &SigningKey,
    verifier_key: &SigningKey,
    cognition_key: &SigningKey,
) -> RegionalHubEndpoint {
    RegionalHubEndpoint {
        hub_id: hub_id.into(),
        region_id: region_id.into(),
        cognition_url: "https://127.0.0.1:4431".into(),
        cognition_server_domain: "cognition.arkhe.local".into(),
        cognition_verifying_key: cognition_key.verifying_key(),
        verifier_url: "https://127.0.0.1:4432".into(),
        verifier_server_domain: "verifier.arkhe.local".into(),
        verifier_verifying_key: verifier_key.verifying_key(),
        evidence_anchor: None,
        quarantine_url: Some(format!("https://{quarantine_addr}")),
        quarantine_server_domain: Some("runtime.arkhe.local".into()),
        hub_verifying_key: hub_key.verifying_key(),
    }
}

#[tokio::test]
async fn test_partial_peer_failure_persists_reconciliation_required_across_restart() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "arkhe-quarantine-reconciliation-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let pki = TestPki::new();
    let mtls = pki.issue("runtime.arkhe.local");
    let gateway_key = SigningKey::from_bytes(&[10u8; 32]);
    let cognition_key = SigningKey::from_bytes(&[11u8; 32]);
    let rt_key_a = SigningKey::from_bytes(&[21u8; 32]);
    let rt_key_b = SigningKey::from_bytes(&[22u8; 32]);
    let rt_key_c = SigningKey::from_bytes(&[23u8; 32]);
    let verifier_key_b = SigningKey::from_bytes(&[32u8; 32]);
    let verifier_key_c = SigningKey::from_bytes(&[33u8; 32]);

    let audit_path_a = tmp_dir.join("hub_a_audit.ndjson");
    let audit_path_b = tmp_dir.join("hub_b_audit.ndjson");
    let audit_path_c = tmp_dir.join("hub_c_audit.ndjson");

    // 1. Sobe peer 1 (`hub-b`) ativo e reserva porta inacessível para peer 2 (`hub-c`).
    let peer_c_addr = reserve_unused_local_addr();
    let dummy_hub_for_peer = RegionalHubEndpoint {
        hub_id: "hub-a".into(),
        region_id: "us-east-1".into(),
        cognition_url: "https://127.0.0.1:4431".into(),
        cognition_server_domain: "cognition.arkhe.local".into(),
        cognition_verifying_key: cognition_key.verifying_key(),
        verifier_url: "https://127.0.0.1:4432".into(),
        verifier_server_domain: "verifier.arkhe.local".into(),
        verifier_verifying_key: rt_key_a.verifying_key(),
        evidence_anchor: None,
        quarantine_url: None,
        quarantine_server_domain: None,
        hub_verifying_key: rt_key_a.verifying_key(),
    };

    let workload_b = arkhe_federation_proto::WorkloadIdentityBinding {
        workload_id: "arkhe-runtime:hub-b".into(),
        binary_sha256: vec![0x91u8; 32],
        trusted_base_manifest_digest: vec![0x92u8; 32],
        compiler_version: "rustc-1.100.1".into(),
    };
    let cfg_b = FederationConfig {
        instance_id: "hub-b".into(),
        region_id: "eu-west-1".into(),
        regional_hubs: vec![dummy_hub_for_peer.clone()],
        quorum_k: 1,
        quorum_n: 1,
        trusted_quarantine_signers: vec![gateway_key.verifying_key(), rt_key_a.verifying_key()],
        gateway_verifying_key: gateway_key.verifying_key(),
        runtime_signing_key: rt_key_b.clone(),
        mtls: mtls.clone(),
        tenant_id: "tenant-l10-reconcile".into(),
        rpc_timeout: Duration::from_secs(2),
        quarantine_listen_addr: Some("127.0.0.1:0".parse().unwrap()),
        quarantine_allowed_peers: vec!["runtime.arkhe.local".into()],
        correlated_audit_path: Some(audit_path_b),
        emergent_policy_budget: EmergentPolicyBudget::default(),
        seam_s7: None,
        fleet_ood_reporter: None,
        cascade_revocation_sla_ms: arkhe_runtime::federation::DEFAULT_CASCADE_REVOCATION_SLA_MS,
        local_workload_identity: Some(workload_b.clone()),
        trusted_workloads: vec![workload_b],
        durability_profile: None,
    };
    let coord_b = FederationCoordinator::try_new_production(cfg_b, None)
        .expect("hub-b deve inicializar em modo produção");
    let (shutdown_b_tx, shutdown_b_rx) = tokio::sync::watch::channel(false);
    let (hub_b_addr, hub_b_handle) = coord_b
        .spawn_quarantine_grpc_server(shutdown_b_rx)
        .await
        .unwrap()
        .unwrap();

    // 2. Configura coordenador `hub-a` com 2 peers obrigatórios: `hub-b` (online) e `hub-c` (offline).
    let workload_a = arkhe_federation_proto::WorkloadIdentityBinding {
        workload_id: "arkhe-runtime:hub-a".into(),
        binary_sha256: vec![0x93u8; 32],
        trusted_base_manifest_digest: vec![0x94u8; 32],
        compiler_version: "rustc-1.100.1".into(),
    };
    let cfg_a = FederationConfig {
        instance_id: "hub-a".into(),
        region_id: "us-east-1".into(),
        regional_hubs: vec![
            build_peer_endpoint(
                "hub-b",
                "eu-west-1",
                hub_b_addr,
                &rt_key_b,
                &verifier_key_b,
                &cognition_key,
            ),
            build_peer_endpoint(
                "hub-c",
                "ap-south-1",
                peer_c_addr,
                &rt_key_c,
                &verifier_key_c,
                &cognition_key,
            ),
        ],
        quorum_k: 2,
        quorum_n: 2,
        trusted_quarantine_signers: vec![gateway_key.verifying_key()],
        gateway_verifying_key: gateway_key.verifying_key(),
        runtime_signing_key: rt_key_a.clone(),
        mtls: mtls.clone(),
        tenant_id: "tenant-l10-reconcile".into(),
        rpc_timeout: Duration::from_millis(800),
        quarantine_listen_addr: Some("127.0.0.1:0".parse().unwrap()),
        quarantine_allowed_peers: vec!["runtime.arkhe.local".into()],
        correlated_audit_path: Some(audit_path_a.clone()),
        emergent_policy_budget: EmergentPolicyBudget::default(),
        seam_s7: None,
        fleet_ood_reporter: None,
        cascade_revocation_sla_ms: arkhe_runtime::federation::DEFAULT_CASCADE_REVOCATION_SLA_MS,
        local_workload_identity: Some(workload_a.clone()),
        trusted_workloads: vec![workload_a],
        durability_profile: None,
    };
    let coord_a = FederationCoordinator::try_new_production(cfg_a.clone(), None)
        .expect("hub-a deve inicializar em modo produção");
    let (shutdown_a_tx, shutdown_a_rx) = tokio::sync::watch::channel(false);
    let (hub_a_addr, hub_a_handle) = coord_a
        .spawn_quarantine_grpc_server(shutdown_a_rx)
        .await
        .unwrap()
        .unwrap();

    // Antes da falha, `/readyz` deve retornar 200 OK.
    let (status_before, body_before) = query_readyz(Arc::clone(&coord_a)).await;
    assert_eq!(status_before, StatusCode::OK);
    assert_eq!(body_before["ready"], Value::Bool(true));

    // 3. Dispara `report_coherence` abaixo do limiar no `hub-a` -> fan-out parcial (hub-b OK, hub-c FALHA).
    let ch = Endpoint::from_shared(format!("https://{hub_a_addr}"))
        .unwrap()
        .tls_config(mtls.client_tls_config("runtime.arkhe.local"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client = FederationQuarantineServiceClient::new(ch);
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut report = CoherenceReport {
        protocol_version: PROTOCOL_VERSION.into(),
        hub_id: "gateway-primary".into(),
        region_id: "us-east-1".into(),
        instance_id: "gateway-1".into(),
        coherence_score_e6: 250_000,
        threshold_e6: 750_000,
        circuit_breaker_tripped: false,
        reported_at_unix: now_unix,
        reason: "partial_peer_failure_fanout_test".into(),
        canonical_digest: Vec::new(),
        signer_public_key: Vec::new(),
        signature: Vec::new(),
        acal_attestation: None,
        ood_hold_state: OodHoldState::OodHold as i32,
    };
    sign_coherence_report(&mut report, &gateway_key);

    let err = client.report_coherence(report).await.expect_err(
        "falha parcial em 1 de 2 peers deve retornar erro fail-closed RECONCILIATION_REQUIRED",
    );
    assert_eq!(err.code(), tonic::Code::Unavailable);
    assert!(
        err.message().contains("RECONCILIATION_REQUIRED"),
        "mensagem deve sinalizar RECONCILIATION_REQUIRED: {}",
        err.message()
    );

    // Hub B (peer saudável) recebeu e aplicou a quarentena; Hub A registrou ReconciliationRequired com hub-c pendente.
    assert!(
        coord_b.active_quarantine(now_unix).is_some(),
        "hub-b deve ter recebido e persistido a ordem de quarentena"
    );
    let pending = coord_a.pending_quarantine_reconciliations().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].state, EffectLedgerState::ReconciliationRequired);
    assert_eq!(pending[0].acked_peer_hub_ids, vec!["hub-b".to_string()]);
    assert_eq!(pending[0].pending_peer_hub_ids, vec!["hub-c".to_string()]);
    assert!(
        derive_quarantine_ledger_path(&audit_path_a).exists(),
        "WAL de quarentena L10 deve existir em disco"
    );

    // `/readyz` deve expor bloqueio fail-closed (503 Service Unavailable).
    let (status_degraded, body_degraded) = query_readyz(Arc::clone(&coord_a)).await;
    assert_eq!(status_degraded, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_degraded["ready"], Value::Bool(false));
    assert_eq!(
        body_degraded["reconciliation_barrier"]["pending_reconciliation_count"],
        Value::from(1)
    );
    assert_eq!(
        body_degraded["reconciliation_barrier"]["state_code"],
        Value::from(DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED)
    );

    // 4. Reinicia completamente o coordenador `hub-a` no mesmo disco.
    let _ = shutdown_a_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), hub_a_handle).await;
    drop(coord_a);

    let coord_a_restarted = FederationCoordinator::try_new_production(cfg_a, None)
        .expect("hub-a reiniciado deve recarregar WAL durável de quarentena L10");

    let pending_after_restart = coord_a_restarted
        .pending_quarantine_reconciliations()
        .unwrap();
    assert_eq!(
        pending_after_restart.len(),
        1,
        "entrada ReconciliationRequired deve sobreviver ao reinício"
    );
    assert_eq!(
        pending_after_restart[0].state,
        EffectLedgerState::ReconciliationRequired
    );
    assert_eq!(
        pending_after_restart[0].pending_peer_hub_ids,
        vec!["hub-c".to_string()]
    );
    assert_eq!(
        pending_after_restart[0].acked_peer_hub_ids,
        vec!["hub-b".to_string()]
    );
    // Mesmo após expiração nominal da ordem, ReconciliationRequired permanece fail-closed!
    assert!(
        coord_a_restarted
            .active_quarantine(now_unix + 10_000)
            .is_some(),
        "ReconciliationRequired deve manter quarentena ativa mesmo após expires_at_unix até reconciliação"
    );

    // `/readyz` após reinício continua 503 fail-closed.
    let (status_restarted, body_restarted) = query_readyz(Arc::clone(&coord_a_restarted)).await;
    assert_eq!(status_restarted, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        body_restarted["reconciliation_barrier"]["pending_reconciliation_count"],
        Value::from(1)
    );

    // Novas emissões de AuthorityToken (`execute_federated_work`) DEVEM ser bloqueadas fail-closed.
    let gate = ContainmentGate::new(AllowAllPolicy);
    let evidence_store = InMemoryEvidenceStore::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecutor {
        calls: Arc::clone(&exec_calls),
    };
    let policy = PolicyBinding {
        policy_id: "l10-reconcile-policy".into(),
        version: 1,
        policy_digest: Digest32([0x44; 32]),
    };
    let telemetry_sk = SigningKey::from_bytes(&[0x55; 32]);
    let telemetry_vk = telemetry_sk.verifying_key();
    let intent = signed_intent(&gateway_key);
    let telemetry = signed_host_telemetry(&intent, &telemetry_sk);
    let blocked_err = coord_a_restarted
        .execute_federated_work(
            &gate,
            &evidence_store,
            &executor,
            &policy,
            intent,
            &telemetry,
            &telemetry_vk,
        )
        .await
        .expect_err(
            "hub-a em ReconciliationRequired após reinício DEVE bloquear emissão de AuthorityToken",
        );
    assert!(
        matches!(blocked_err, FederationError::NetworkQuarantined { .. }),
        "esperava NetworkQuarantined, obteve {blocked_err:?}"
    );
    assert_eq!(
        exec_calls.load(Ordering::SeqCst),
        0,
        "nenhuma execução pode ocorrer sob ReconciliationRequired"
    );

    // 5. Religa `hub-c` no endereço esperado e executa reconciliação -> `ReconciliationRequired -> Commit`.
    let workload_c = arkhe_federation_proto::WorkloadIdentityBinding {
        workload_id: "arkhe-runtime:hub-c".into(),
        binary_sha256: vec![0x95u8; 32],
        trusted_base_manifest_digest: vec![0x96u8; 32],
        compiler_version: "rustc-1.100.1".into(),
    };
    let cfg_c = FederationConfig {
        instance_id: "hub-c".into(),
        region_id: "ap-south-1".into(),
        regional_hubs: vec![dummy_hub_for_peer],
        quorum_k: 1,
        quorum_n: 1,
        trusted_quarantine_signers: vec![gateway_key.verifying_key(), rt_key_a.verifying_key()],
        gateway_verifying_key: gateway_key.verifying_key(),
        runtime_signing_key: rt_key_c,
        mtls,
        tenant_id: "tenant-l10-reconcile".into(),
        rpc_timeout: Duration::from_secs(2),
        quarantine_listen_addr: Some(peer_c_addr),
        quarantine_allowed_peers: vec!["runtime.arkhe.local".into()],
        correlated_audit_path: Some(audit_path_c),
        emergent_policy_budget: EmergentPolicyBudget::default(),
        seam_s7: None,
        fleet_ood_reporter: None,
        cascade_revocation_sla_ms: arkhe_runtime::federation::DEFAULT_CASCADE_REVOCATION_SLA_MS,
        local_workload_identity: Some(workload_c.clone()),
        trusted_workloads: vec![workload_c],
        durability_profile: None,
    };
    let coord_c = FederationCoordinator::try_new_production(cfg_c, None)
        .expect("hub-c deve inicializar para reconciliação");
    let (shutdown_c_tx, shutdown_c_rx) = tokio::sync::watch::channel(false);
    let (_hub_c_addr, hub_c_handle) = coord_c
        .spawn_quarantine_grpc_server(shutdown_c_rx)
        .await
        .unwrap()
        .unwrap();

    let reconciled = coord_a_restarted
        .reconcile_pending_quarantines()
        .await
        .expect("reconciliação deve concluir quando hub-c retorna");
    assert_eq!(reconciled.len(), 1);
    assert_eq!(reconciled[0].state, EffectLedgerState::Commit);
    assert!(reconciled[0].pending_peer_hub_ids.is_empty());
    assert_eq!(
        reconciled[0].acked_peer_hub_ids,
        vec!["hub-b".to_string(), "hub-c".to_string()]
    );
    assert!(
        coord_c.active_quarantine(now_unix).is_some(),
        "hub-c deve estar em quarentena após reconciliação confirmada"
    );

    // Após confirmação de Commit de todos os peers, `/readyz` volta para 200 OK.
    let (status_recovered, body_recovered) = query_readyz(Arc::clone(&coord_a_restarted)).await;
    assert_eq!(status_recovered, StatusCode::OK);
    assert_eq!(body_recovered["ready"], Value::Bool(true));
    assert_eq!(
        body_recovered["reconciliation_barrier"]["pending_reconciliation_count"],
        Value::from(0)
    );

    let _ = shutdown_b_tx.send(true);
    let _ = shutdown_c_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), hub_b_handle).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), hub_c_handle).await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_wal_quarantine_ledger_enforces_canonical_transitions_and_rejects_corrupted_wal() {
    use arkhe_runtime::effect_ledger::QuarantineOrderSnapshot;

    let tmp_dir = std::env::temp_dir().join(format!(
        "arkhe-quarantine-wal-contract-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let wal_path = tmp_dir.join("quarantine.wal.ndjson");

    let store = WalQuarantineLedgerStore::open_with_profile(
        wal_path.clone(),
        DurabilityProfile::SingleNodeDev,
    )
    .unwrap();
    let snapshot = QuarantineOrderSnapshot {
        protocol_version: PROTOCOL_VERSION.into(),
        order_id: "q-contract-1".into(),
        issuer_hub_id: "hub-a".into(),
        region_id: "us-east-1".into(),
        reason: "contract-check".into(),
        coherence_score_e6: 100_000,
        threshold_e6: 750_000,
        issued_at_unix: 1_700_000_000,
        expires_at_unix: 1_700_000_300,
        canonical_digest_hex: "aa".repeat(32),
        signer_public_key_hex: "bb".repeat(32),
        signature_hex: "cc".repeat(64),
        ood_hold_state: OodHoldState::Quarantined as i32,
    };

    let prepared = store
        .prepare(
            snapshot,
            vec!["hub-b".into(), "hub-c".into()],
            1_700_000_000,
        )
        .unwrap();
    assert_eq!(prepared.state, EffectLedgerState::Prepare);
    assert_eq!(prepared.fence, 1);

    // Transição ilegal Prepare -> Commit (pulando Execute) deve falhar fechado.
    let illegal = store.transition(
        "q-contract-1",
        EffectLedgerState::Commit,
        vec![],
        vec!["hub-b".into(), "hub-c".into()],
        Some("aa".repeat(32)),
        None,
        1_700_000_001,
    );
    assert!(matches!(illegal, Err(QuarantineLedgerError::Contract(_))));

    // Prepare -> Execute -> Commit com peers pendentes também deve falhar fechado.
    store
        .transition(
            "q-contract-1",
            EffectLedgerState::Execute,
            vec!["hub-b".into(), "hub-c".into()],
            vec![],
            None,
            None,
            1_700_000_001,
        )
        .unwrap();
    let commit_with_pending = store.transition(
        "q-contract-1",
        EffectLedgerState::Commit,
        vec!["hub-c".into()],
        vec!["hub-b".into()],
        Some("aa".repeat(32)),
        None,
        1_700_000_002,
    );
    assert!(matches!(
        commit_with_pending,
        Err(QuarantineLedgerError::Contract(_))
    ));

    // Corrupção no WAL deve falhar fechado na reabertura.
    std::fs::OpenOptions::new()
        .append(true)
        .open(&wal_path)
        .and_then(|mut f| std::io::Write::write_all(&mut f, b"{corrupted-json\n"))
        .unwrap();
    let reopen =
        WalQuarantineLedgerStore::open_with_profile(wal_path, DurabilityProfile::SingleNodeDev);
    assert!(matches!(
        reopen,
        Err(QuarantineLedgerError::CorruptedWal(_))
    ));

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test(flavor = "current_thread")]
async fn test_current_thread_quarantine_apply_and_reconcile_nonblocking_and_durable_across_restart()
{
    use arkhe_federation_proto::{sign_quarantine_order, NetworkQuarantineOrder};

    let tmp_dir = std::env::temp_dir().join(format!(
        "arkhe-quarantine-current-thread-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let pki = TestPki::new();
    let mtls = pki.issue("runtime.arkhe.local");
    let gateway_key = SigningKey::from_bytes(&[40u8; 32]);
    let cognition_key = SigningKey::from_bytes(&[41u8; 32]);
    let rt_key_a = SigningKey::from_bytes(&[42u8; 32]);
    let rt_key_b = SigningKey::from_bytes(&[43u8; 32]);
    let verifier_key_b = SigningKey::from_bytes(&[44u8; 32]);

    let audit_path_a = tmp_dir.join("hub_a_current_thread_audit.ndjson");
    let audit_path_b = tmp_dir.join("hub_b_current_thread_audit.ndjson");

    let dummy_hub_a = RegionalHubEndpoint {
        hub_id: "hub-a".into(),
        region_id: "us-east-1".into(),
        cognition_url: "https://127.0.0.1:4431".into(),
        cognition_server_domain: "cognition.arkhe.local".into(),
        cognition_verifying_key: cognition_key.verifying_key(),
        verifier_url: "https://127.0.0.1:4432".into(),
        verifier_server_domain: "verifier.arkhe.local".into(),
        verifier_verifying_key: rt_key_a.verifying_key(),
        evidence_anchor: None,
        quarantine_url: None,
        quarantine_server_domain: None,
        hub_verifying_key: rt_key_a.verifying_key(),
    };

    // Sobe peer `hub-b` no mesmo runtime `current_thread`.
    let workload_b_ct = arkhe_federation_proto::WorkloadIdentityBinding {
        workload_id: "arkhe-runtime:hub-b-ct".into(),
        binary_sha256: vec![0x97u8; 32],
        trusted_base_manifest_digest: vec![0x98u8; 32],
        compiler_version: "rustc-1.100.1".into(),
    };
    let cfg_b = FederationConfig {
        instance_id: "hub-b".into(),
        region_id: "eu-west-1".into(),
        regional_hubs: vec![dummy_hub_a],
        quorum_k: 1,
        quorum_n: 1,
        trusted_quarantine_signers: vec![gateway_key.verifying_key(), rt_key_a.verifying_key()],
        gateway_verifying_key: gateway_key.verifying_key(),
        runtime_signing_key: rt_key_b.clone(),
        mtls: mtls.clone(),
        tenant_id: "tenant-l10-current-thread".into(),
        rpc_timeout: Duration::from_secs(2),
        quarantine_listen_addr: Some("127.0.0.1:0".parse().unwrap()),
        quarantine_allowed_peers: vec!["runtime.arkhe.local".into()],
        correlated_audit_path: Some(audit_path_b.clone()),
        emergent_policy_budget: EmergentPolicyBudget::default(),
        seam_s7: None,
        fleet_ood_reporter: None,
        cascade_revocation_sla_ms: arkhe_runtime::federation::DEFAULT_CASCADE_REVOCATION_SLA_MS,
        local_workload_identity: Some(workload_b_ct.clone()),
        trusted_workloads: vec![workload_b_ct],
        durability_profile: None,
    };
    let coord_b = FederationCoordinator::try_new_production(cfg_b.clone(), None)
        .expect("hub-b deve inicializar em modo produção");
    let (shutdown_b_tx, shutdown_b_rx) = tokio::sync::watch::channel(false);
    let (hub_b_addr, hub_b_handle) = coord_b
        .spawn_quarantine_grpc_server(shutdown_b_rx)
        .await
        .unwrap()
        .unwrap();

    let workload_a_ct = arkhe_federation_proto::WorkloadIdentityBinding {
        workload_id: "arkhe-runtime:hub-a-ct".into(),
        binary_sha256: vec![0x99u8; 32],
        trusted_base_manifest_digest: vec![0x9au8; 32],
        compiler_version: "rustc-1.100.1".into(),
    };
    let cfg_a = FederationConfig {
        instance_id: "hub-a".into(),
        region_id: "us-east-1".into(),
        regional_hubs: vec![build_peer_endpoint(
            "hub-b",
            "eu-west-1",
            hub_b_addr,
            &rt_key_b,
            &verifier_key_b,
            &cognition_key,
        )],
        quorum_k: 1,
        quorum_n: 1,
        trusted_quarantine_signers: vec![gateway_key.verifying_key(), rt_key_a.verifying_key()],
        gateway_verifying_key: gateway_key.verifying_key(),
        runtime_signing_key: rt_key_a.clone(),
        mtls: mtls.clone(),
        tenant_id: "tenant-l10-current-thread".into(),
        rpc_timeout: Duration::from_secs(2),
        quarantine_listen_addr: None,
        quarantine_allowed_peers: vec!["runtime.arkhe.local".into()],
        correlated_audit_path: Some(audit_path_a.clone()),
        emergent_policy_budget: EmergentPolicyBudget::default(),
        seam_s7: None,
        fleet_ood_reporter: None,
        cascade_revocation_sla_ms: arkhe_runtime::federation::DEFAULT_CASCADE_REVOCATION_SLA_MS,
        local_workload_identity: Some(workload_a_ct.clone()),
        trusted_workloads: vec![workload_a_ct],
        durability_profile: None,
    };
    let coord_a = FederationCoordinator::try_new_production(cfg_a.clone(), None)
        .expect("hub-a deve inicializar em modo produção");

    // Tarefa concorrente no mesmo runtime `current_thread` para confirmar que o loop
    // assíncrono continua progredindo durante a aplicação e reconciliação de ordens.
    let ticks = Arc::new(AtomicUsize::new(0));
    let ticks_bg = Arc::clone(&ticks);
    let stop_bg = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_bg_task = Arc::clone(&stop_bg);
    let bg_handle = tokio::spawn(async move {
        while !stop_bg_task.load(Ordering::Relaxed) {
            ticks_bg.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    });

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    // 1. Aplica ordem diretamente via `apply_network_quarantine_order` (coalescing 3 registros).
    let mut direct_order = NetworkQuarantineOrder {
        protocol_version: PROTOCOL_VERSION.into(),
        order_id: "q-ct-apply-1".into(),
        issuer_hub_id: "gateway-primary".into(),
        region_id: "us-east-1".into(),
        reason: "current_thread_apply_test".into(),
        coherence_score_e6: 120_000,
        threshold_e6: 750_000,
        issued_at_unix: now_unix,
        expires_at_unix: now_unix + 600,
        attestations: Vec::new(),
        canonical_digest: Vec::new(),
        signer_public_key: Vec::new(),
        signature: Vec::new(),
        ood_hold_state: OodHoldState::Quarantined as i32,
    };
    sign_quarantine_order(&mut direct_order, &gateway_key);

    let ack = coord_a
        .apply_network_quarantine_order(direct_order.clone(), now_unix)
        .await
        .expect("apply_network_quarantine_order deve concluir sem bloquear current_thread");
    assert!(ack.quarantine_active);
    assert_eq!(ack.order_id, "q-ct-apply-1");

    // 2. Prepara uma ordem pendente para `hub-b` e reconcilia via `reconcile_quarantine_order`
    //    no mesmo runtime `current_thread` (cliente e servidor mTLS na mesma thread Tokio).
    let mut reconcile_order = NetworkQuarantineOrder {
        protocol_version: PROTOCOL_VERSION.into(),
        order_id: "q-ct-reconcile-1".into(),
        issuer_hub_id: "hub-a".into(),
        region_id: "us-east-1".into(),
        reason: "current_thread_reconcile_test".into(),
        coherence_score_e6: 100_000,
        threshold_e6: 750_000,
        issued_at_unix: now_unix,
        expires_at_unix: now_unix + 600,
        attestations: Vec::new(),
        canonical_digest: Vec::new(),
        signer_public_key: Vec::new(),
        signature: Vec::new(),
        ood_hold_state: OodHoldState::Quarantined as i32,
    };
    sign_quarantine_order(&mut reconcile_order, &rt_key_a);
    let reconcile_snapshot = arkhe_runtime::effect_ledger::QuarantineOrderSnapshot {
        protocol_version: reconcile_order.protocol_version.clone(),
        order_id: reconcile_order.order_id.clone(),
        issuer_hub_id: reconcile_order.issuer_hub_id.clone(),
        region_id: reconcile_order.region_id.clone(),
        reason: reconcile_order.reason.clone(),
        coherence_score_e6: reconcile_order.coherence_score_e6,
        threshold_e6: reconcile_order.threshold_e6,
        issued_at_unix: reconcile_order.issued_at_unix,
        expires_at_unix: reconcile_order.expires_at_unix,
        canonical_digest_hex: hex::encode(&reconcile_order.canonical_digest),
        signer_public_key_hex: hex::encode(&reconcile_order.signer_public_key),
        signature_hex: hex::encode(&reconcile_order.signature),
        ood_hold_state: reconcile_order.ood_hold_state,
    };
    coord_a
        .quarantine_ledger()
        .prepare_async(reconcile_snapshot, vec!["hub-b".into()], now_unix)
        .await
        .expect("prepare_async deve persistir ordem pendente");

    let reconciled = coord_a
        .reconcile_quarantine_order("q-ct-reconcile-1")
        .await
        .expect("reconcile_quarantine_order deve concluir no runtime current_thread");
    assert_eq!(reconciled.state, EffectLedgerState::Commit);
    assert!(reconciled.pending_peer_hub_ids.is_empty());
    assert_eq!(reconciled.acked_peer_hub_ids, vec!["hub-b".to_string()]);

    stop_bg.store(true, Ordering::Relaxed);
    let _ = bg_handle.await;
    assert!(
        ticks.load(Ordering::Relaxed) > 0,
        "tarefa concorrente no runtime current_thread deve progredir durante escritas WAL"
    );

    // 3. Reinicia ambos os coordenadores e verifica persistência durável no WAL.
    let _ = shutdown_b_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), hub_b_handle).await;
    drop(coord_a);
    drop(coord_b);

    let coord_a_restarted = FederationCoordinator::try_new_production(cfg_a, None)
        .expect("hub-a reiniciado deve recarregar WAL sem corrupção");
    let direct_entry = coord_a_restarted
        .quarantine_ledger()
        .get("q-ct-apply-1")
        .unwrap()
        .expect("ordem aplicada deve persistir após reinício");
    assert_eq!(direct_entry.state, EffectLedgerState::Commit);
    assert_eq!(direct_entry.fence, 3);

    let reconciled_entry = coord_a_restarted
        .quarantine_ledger()
        .get("q-ct-reconcile-1")
        .unwrap()
        .expect("ordem reconciliada deve persistir após reinício");
    assert_eq!(reconciled_entry.state, EffectLedgerState::Commit);
    assert_eq!(reconciled_entry.fence, 3);
    assert_eq!(
        reconciled_entry.acked_peer_hub_ids,
        vec!["hub-b".to_string()]
    );

    let coord_b_restarted = FederationCoordinator::try_new_production(cfg_b, None)
        .expect("hub-b reiniciado deve recarregar WAL sem corrupção");
    let peer_entry = coord_b_restarted
        .quarantine_ledger()
        .get("q-ct-reconcile-1")
        .unwrap()
        .expect("hub-b deve ter persistido ordem propagada após reinício");
    assert_eq!(peer_entry.state, EffectLedgerState::Commit);
    assert_eq!(peer_entry.fence, 3);

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_wal_quarantine_ledger_async_wrappers_persist_concurrently_without_corrupting_wal() {
    use arkhe_runtime::effect_ledger::QuarantineOrderSnapshot;

    let tmp_dir = std::env::temp_dir().join(format!(
        "arkhe-quarantine-wal-async-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let wal_path = tmp_dir.join("quarantine_async.wal.ndjson");

    let store = Arc::new(
        WalQuarantineLedgerStore::open_with_profile(
            wal_path.clone(),
            DurabilityProfile::SingleNodeDev,
        )
        .unwrap(),
    );

    let make_snapshot = |order_id: &str| QuarantineOrderSnapshot {
        protocol_version: PROTOCOL_VERSION.into(),
        order_id: order_id.into(),
        issuer_hub_id: "hub-a".into(),
        region_id: "us-east-1".into(),
        reason: "async-wal-regression".into(),
        coherence_score_e6: 120_000,
        threshold_e6: 750_000,
        issued_at_unix: 1_700_000_000,
        expires_at_unix: 1_700_000_600,
        canonical_digest_hex: "aa".repeat(32),
        signer_public_key_hex: "bb".repeat(32),
        signature_hex: "cc".repeat(64),
        ood_hold_state: OodHoldState::Quarantined as i32,
    };

    // 1. Ciclo completo assíncrono: Prepare -> Execute -> ReconciliationRequired -> Progress -> Commit.
    let prepared = store
        .prepare_async(
            make_snapshot("q-async-lifecycle"),
            vec!["hub-b".into(), "hub-c".into()],
            1_700_000_000,
        )
        .await
        .unwrap();
    assert_eq!(prepared.state, EffectLedgerState::Prepare);
    assert_eq!(prepared.fence, 1);

    let executed = store
        .transition_async(
            "q-async-lifecycle",
            EffectLedgerState::Execute,
            vec!["hub-b".into(), "hub-c".into()],
            vec![],
            None,
            None,
            1_700_000_001,
        )
        .await
        .unwrap();
    assert_eq!(executed.state, EffectLedgerState::Execute);
    assert_eq!(executed.fence, 2);

    let reconcile = store
        .transition_async(
            "q-async-lifecycle",
            EffectLedgerState::ReconciliationRequired,
            vec!["hub-b".into(), "hub-c".into()],
            vec![],
            None,
            Some("peers temporariamente indisponíveis".into()),
            1_700_000_002,
        )
        .await
        .unwrap();
    assert_eq!(reconcile.state, EffectLedgerState::ReconciliationRequired);
    assert_eq!(reconcile.fence, 3);

    let progress = store
        .record_reconciliation_progress_async(
            "q-async-lifecycle",
            vec!["hub-c".into()],
            vec!["hub-b".into()],
            "hub-b confirmado; hub-c ainda pendente".into(),
            1_700_000_003,
        )
        .await
        .unwrap();
    assert_eq!(progress.fence, 4);
    assert_eq!(progress.acked_peer_hub_ids, vec!["hub-b".to_string()]);
    assert_eq!(progress.pending_peer_hub_ids, vec!["hub-c".to_string()]);

    let committed = store
        .transition_async(
            "q-async-lifecycle",
            EffectLedgerState::Commit,
            vec![],
            vec!["hub-b".into(), "hub-c".into()],
            Some("aa".repeat(32)),
            None,
            1_700_000_004,
        )
        .await
        .unwrap();
    assert_eq!(committed.state, EffectLedgerState::Commit);
    assert_eq!(committed.fence, 5);

    // 2. Escritas assíncronas concorrentes em múltiplas ordens preservam integridade do WAL.
    let mut handles = Vec::new();
    for idx in 0..8usize {
        let store_c = Arc::clone(&store);
        let order_id = format!("q-async-concurrent-{idx}");
        let snap = make_snapshot(&order_id);
        handles.push(tokio::spawn(async move {
            store_c
                .prepare_async(snap, vec!["hub-b".into()], 1_700_000_100 + idx as i64)
                .await
                .unwrap();
            store_c
                .transition_async(
                    &order_id,
                    EffectLedgerState::Execute,
                    vec!["hub-b".into()],
                    vec![],
                    None,
                    None,
                    1_700_000_200 + idx as i64,
                )
                .await
                .unwrap();
            store_c
                .transition_async(
                    &order_id,
                    EffectLedgerState::Commit,
                    vec![],
                    vec!["hub-b".into()],
                    Some("aa".repeat(32)),
                    None,
                    1_700_000_300 + idx as i64,
                )
                .await
                .unwrap();
        }));
    }
    for handle in handles {
        handle.await.unwrap();
    }

    // 3. Reabertura a partir do disco reidrata todas as 9 entradas com fences intactos.
    drop(store);
    let reopened =
        WalQuarantineLedgerStore::open_with_profile(wal_path, DurabilityProfile::SingleNodeDev)
            .unwrap();
    let entries = reopened.list_entries().unwrap();
    assert_eq!(entries.len(), 9);
    let lifecycle = reopened.get("q-async-lifecycle").unwrap().unwrap();
    assert_eq!(lifecycle.state, EffectLedgerState::Commit);
    assert_eq!(lifecycle.fence, 5);
    for idx in 0..8usize {
        let entry = reopened
            .get(&format!("q-async-concurrent-{idx}"))
            .unwrap()
            .unwrap();
        assert_eq!(entry.state, EffectLedgerState::Commit);
        assert_eq!(entry.fence, 3);
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn quarantine_fanout_reuses_persistent_mtls_pool_and_retries_transient_peer_failure() {
    use arkhe_federation_proto::{
        apply_server_resilience, sign_quarantine_ack, FederationQuarantineService,
        FederationQuarantineServiceServer, NetworkQuarantineOrder, QuarantineAck,
        DEFAULT_GRPC_CONCURRENCY_LIMIT_PER_CONNECTION, DEFAULT_HTTP2_KEEP_ALIVE_INTERVAL,
        DEFAULT_HTTP2_KEEP_ALIVE_TIMEOUT,
    };
    use tokio::net::TcpListener;
    use tokio_stream::wrappers::TcpListenerStream;
    use tonic::{Request, Response, Status};

    // 1. Verifica contrato canônico MtlsServerResilienceConfig aplicado em spawn_quarantine_grpc_server.
    let resilience = FederationCoordinator::quarantine_server_resilience_config();
    assert_eq!(
        resilience.concurrency_limit_per_connection,
        DEFAULT_GRPC_CONCURRENCY_LIMIT_PER_CONNECTION
    );
    assert_eq!(
        resilience.http2_keepalive_interval,
        DEFAULT_HTTP2_KEEP_ALIVE_INTERVAL
    );
    assert_eq!(
        resilience.http2_keepalive_timeout,
        DEFAULT_HTTP2_KEEP_ALIVE_TIMEOUT
    );

    struct FlakyQuarantinePeer {
        peer_key: SigningKey,
        remaining_unavailable: Arc<AtomicUsize>,
        calls: Arc<AtomicUsize>,
    }

    #[tonic::async_trait]
    impl FederationQuarantineService for FlakyQuarantinePeer {
        async fn report_coherence(
            &self,
            _request: Request<CoherenceReport>,
        ) -> Result<Response<QuarantineAck>, Status> {
            Err(Status::unimplemented("peer test stub"))
        }

        async fn propagate_quarantine(
            &self,
            request: Request<NetworkQuarantineOrder>,
        ) -> Result<Response<QuarantineAck>, Status> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            loop {
                let current = self.remaining_unavailable.load(Ordering::SeqCst);
                if current == 0 {
                    break;
                }
                if self
                    .remaining_unavailable
                    .compare_exchange(current, current - 1, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    return Err(Status::unavailable("transient peer overload"));
                }
            }
            let order = request.into_inner();
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            let mut ack = QuarantineAck {
                protocol_version: PROTOCOL_VERSION.into(),
                hub_id: "hub-flaky".into(),
                region_id: "eu-central-1".into(),
                order_id: order.order_id,
                quarantine_active: true,
                acked_at_unix: now,
                signer_public_key: Vec::new(),
                signature: Vec::new(),
                ood_hold_state: OodHoldState::Quarantined as i32,
            };
            sign_quarantine_ack(&mut ack, &self.peer_key);
            Ok(Response::new(ack))
        }
    }

    let tmp_dir = std::env::temp_dir().join(format!(
        "arkhe-quarantine-pool-retry-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let pki = TestPki::new();
    let mtls = pki.issue("runtime.arkhe.local");
    let gateway_key = SigningKey::from_bytes(&[71u8; 32]);
    let cognition_key = SigningKey::from_bytes(&[72u8; 32]);
    let verifier_key = SigningKey::from_bytes(&[73u8; 32]);
    let rt_key_a = SigningKey::from_bytes(&[74u8; 32]);
    let flaky_peer_key = SigningKey::from_bytes(&[75u8; 32]);

    // 2. Sobe peer mTLS efêmero com 1 falha transitória `Status::unavailable` seguida de sucesso.
    let remaining_unavailable = Arc::new(AtomicUsize::new(1));
    let peer_calls = Arc::new(AtomicUsize::new(0));
    let peer_svc = FlakyQuarantinePeer {
        peer_key: flaky_peer_key.clone(),
        remaining_unavailable: Arc::clone(&remaining_unavailable),
        calls: Arc::clone(&peer_calls),
    };
    let peer_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peer_listener.local_addr().unwrap();
    let (peer_shutdown_tx, mut peer_shutdown_rx) = tokio::sync::watch::channel(false);
    let peer_builder = tonic::transport::Server::builder()
        .tls_config(mtls.server_tls_config())
        .unwrap();
    let mut peer_builder = apply_server_resilience(peer_builder, &resilience).unwrap();
    let peer_handle = tokio::spawn(async move {
        let shutdown_fut = async move {
            while !*peer_shutdown_rx.borrow() {
                if peer_shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
        };
        let _ = peer_builder
            .add_service(FederationQuarantineServiceServer::new(peer_svc))
            .serve_with_incoming_shutdown(TcpListenerStream::new(peer_listener), shutdown_fut)
            .await;
    });

    // 3. Sobe coordenador `hub-a` com `spawn_quarantine_grpc_server` (aplicando MtlsServerResilienceConfig).
    let audit_path_a = tmp_dir.join("hub_a_pool_retry_audit.ndjson");
    let workload_a_retry = arkhe_federation_proto::WorkloadIdentityBinding {
        workload_id: "arkhe-runtime:hub-a-retry".into(),
        binary_sha256: vec![0x9bu8; 32],
        trusted_base_manifest_digest: vec![0x9cu8; 32],
        compiler_version: "rustc-1.100.1".into(),
    };
    let cfg_a = FederationConfig {
        instance_id: "hub-a".into(),
        region_id: "us-east-1".into(),
        regional_hubs: vec![build_peer_endpoint(
            "hub-flaky",
            "eu-central-1",
            peer_addr,
            &flaky_peer_key,
            &verifier_key,
            &cognition_key,
        )],
        quorum_k: 1,
        quorum_n: 1,
        trusted_quarantine_signers: vec![gateway_key.verifying_key(), rt_key_a.verifying_key()],
        gateway_verifying_key: gateway_key.verifying_key(),
        runtime_signing_key: rt_key_a.clone(),
        mtls: mtls.clone(),
        tenant_id: "tenant-l10-pool-retry".into(),
        rpc_timeout: Duration::from_secs(2),
        quarantine_listen_addr: Some("127.0.0.1:0".parse().unwrap()),
        quarantine_allowed_peers: vec!["runtime.arkhe.local".into()],
        correlated_audit_path: Some(audit_path_a.clone()),
        emergent_policy_budget: EmergentPolicyBudget::default(),
        seam_s7: None,
        fleet_ood_reporter: None,
        cascade_revocation_sla_ms: arkhe_runtime::federation::DEFAULT_CASCADE_REVOCATION_SLA_MS,
        local_workload_identity: Some(workload_a_retry.clone()),
        trusted_workloads: vec![workload_a_retry],
        durability_profile: None,
    };
    let coord_a = FederationCoordinator::try_new_production(cfg_a, None)
        .expect("hub-a deve inicializar em modo produção");
    let (shutdown_a_tx, shutdown_a_rx) = tokio::sync::watch::channel(false);
    let (hub_a_addr, hub_a_handle) = coord_a
        .spawn_quarantine_grpc_server(shutdown_a_rx)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(coord_a.client_registry().handshake_count(), 0);

    let channel_to_a = Endpoint::from_shared(format!("https://{hub_a_addr}"))
        .unwrap()
        .tls_config(mtls.client_tls_config("runtime.arkhe.local"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client_to_a = FederationQuarantineServiceClient::new(channel_to_a);

    let make_report = |reason: &str| {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let mut report = CoherenceReport {
            protocol_version: PROTOCOL_VERSION.into(),
            hub_id: "hub-a".into(),
            region_id: "us-east-1".into(),
            instance_id: "inst-pool-retry".into(),
            coherence_score_e6: 120_000,
            threshold_e6: 750_000,
            circuit_breaker_tripped: true,
            reported_at_unix: now,
            reason: reason.into(),
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
            acal_attestation: None,
            ood_hold_state: OodHoldState::OodHold as i32,
        };
        sign_coherence_report(&mut report, &gateway_key);
        report
    };

    // 4. Primeiro ciclo de fan-out: falha transitória na tentativa 0 + sucesso no retry 1,
    // convergindo para `Commit` no primeiro ciclo com apenas 1 handshake mTLS em `client_registry`.
    let ack1 = client_to_a
        .report_coherence(make_report("transient_retry_cycle_1"))
        .await
        .expect("primeiro ciclo deve convergir após retry transitório")
        .into_inner();
    assert!(ack1.quarantine_active);
    assert_eq!(peer_calls.load(Ordering::SeqCst), 2);
    assert_eq!(coord_a.client_registry().handshake_count(), 1);
    assert_eq!(coord_a.client_registry().cached_channel_count(), 1);

    let ledger_store = WalQuarantineLedgerStore::open_with_profile(
        derive_quarantine_ledger_path(&audit_path_a),
        DurabilityProfile::SingleNodeDev,
    )
    .unwrap();
    let entry1 = ledger_store
        .get(&ack1.order_id)
        .unwrap()
        .expect("ordem 1 deve estar persistida no ledger");
    assert_eq!(entry1.state, EffectLedgerState::Commit);
    assert!(entry1.pending_peer_hub_ids.is_empty());
    assert_eq!(entry1.acked_peer_hub_ids, vec!["hub-flaky".to_string()]);

    // Saúde EWMA deve registrar a falha transitória seguida de recuperação limpa.
    let snapshots = coord_a.hub_health_snapshots();
    let flaky_health = snapshots
        .iter()
        .find(|s| s.hub_id == "hub-flaky")
        .expect("hub-flaky deve constar no EwmaHubHealthTracker");
    assert_eq!(flaky_health.total_failures, 1);
    assert_eq!(flaky_health.total_successes, 1);
    assert_eq!(flaky_health.consecutive_failures, 0);
    assert!(!flaky_health.circuit_open);

    // 5. Segundo ciclo de fan-out: reutiliza o canal mTLS persistente sem novo handshake.
    let ack2 = client_to_a
        .report_coherence(make_report("persistent_pool_reuse_cycle_2"))
        .await
        .expect("segundo ciclo deve reutilizar canal persistente")
        .into_inner();
    assert!(ack2.quarantine_active);
    assert_eq!(peer_calls.load(Ordering::SeqCst), 3);
    assert_eq!(
        coord_a.client_registry().handshake_count(),
        1,
        "canal mTLS persistente deve ser reutilizado sem novo handshake"
    );

    let snapshots_after = coord_a.hub_health_snapshots();
    let flaky_health_after = snapshots_after
        .iter()
        .find(|s| s.hub_id == "hub-flaky")
        .unwrap();
    assert_eq!(flaky_health_after.total_successes, 2);
    assert_eq!(flaky_health_after.consecutive_failures, 0);

    let _ = shutdown_a_tx.send(true);
    let _ = peer_shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), hub_a_handle).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), peer_handle).await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

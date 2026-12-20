//! Testes de integração do ledger append-only de reconciliação de quarentena
//! acoplado ao `correlated_audit_path` e reutilizando `EffectLedgerState`.

use arkhe_federation_proto::{
    sign_coherence_report, verify_quarantine_ack, CoherenceReport,
    FederationQuarantineServiceClient, MtlsMaterials, PROTOCOL_VERSION,
};
use arkhe_runtime::{
    effect_ledger::EffectLedgerState,
    emergent_aggregator::{verify_correlated_audit_log, EmergentPolicyBudget},
    federation::{
        derive_quarantine_reconciliation_path, read_quarantine_reconciliation_entries,
        FederationConfig, FederationCoordinator, RegionalHubEndpoint,
    },
};
use ed25519_dalek::SigningKey;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair, SanType,
};
use std::{
    collections::HashMap,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tonic::transport::Endpoint;

struct TestPki {
    ca_pem: Vec<u8>,
    issuer: Issuer<'static, KeyPair>,
}

impl TestPki {
    fn new() -> Self {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "arkhe-quarantine-reconcile-ca");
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

fn dummy_hub_endpoint(
    hub_id: &str,
    region_id: &str,
    key_seed: u8,
    quarantine_url: Option<String>,
    quarantine_domain: Option<String>,
    hub_key: SigningKey,
) -> RegionalHubEndpoint {
    let cog_key = SigningKey::from_bytes(&[key_seed; 32]);
    let ver_key = SigningKey::from_bytes(&[key_seed.wrapping_add(1); 32]);
    RegionalHubEndpoint {
        hub_id: hub_id.into(),
        region_id: region_id.into(),
        cognition_url: "https://127.0.0.1:4443".into(),
        cognition_server_domain: "cognition.arkhe.local".into(),
        cognition_verifying_key: cog_key.verifying_key(),
        verifier_url: "https://127.0.0.1:4444".into(),
        verifier_server_domain: "verifier.arkhe.local".into(),
        verifier_verifying_key: ver_key.verifying_key(),
        evidence_anchor: None,
        quarantine_url,
        quarantine_server_domain: quarantine_domain,
        hub_verifying_key: hub_key.verifying_key(),
    }
}

#[tokio::test]
async fn test_partial_peer_failure_persists_reconciliation_required_across_restart() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "arkhe-quarantine-reconciliation-{}",
        uuid::Uuid::new_v4()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let audit_path_a = tmp_dir.join("hub_a_audit.ndjson");
    let audit_path_b = tmp_dir.join("hub_b_audit.ndjson");

    let pki = TestPki::new();
    let mtls_runtime = pki.issue("runtime.arkhe.local");

    let gateway_key = SigningKey::from_bytes(&[11u8; 32]);
    let rt_key_a = SigningKey::from_bytes(&[21u8; 32]);
    let rt_key_b = SigningKey::from_bytes(&[31u8; 32]);
    let rt_key_c = SigningKey::from_bytes(&[41u8; 32]);

    // 1. Sobe Hub B (peer online) com servidor mTLS de quarentena e auditoria durável.
    let cfg_b = FederationConfig {
        instance_id: "runtime-hub-b".into(),
        region_id: "eu-west-1".into(),
        regional_hubs: vec![dummy_hub_endpoint(
            "hub-b-self",
            "eu-west-1",
            60,
            None,
            None,
            rt_key_b.clone(),
        )],
        quorum_k: 1,
        quorum_n: 1,
        trusted_quarantine_signers: vec![gateway_key.verifying_key(), rt_key_a.verifying_key()],
        gateway_verifying_key: gateway_key.verifying_key(),
        runtime_signing_key: rt_key_b.clone(),
        mtls: mtls_runtime.clone(),
        tenant_id: "tenant-quarantine-reconcile".into(),
        rpc_timeout: Duration::from_secs(2),
        quarantine_listen_addr: Some("127.0.0.1:0".parse().unwrap()),
        quarantine_allowed_peers: vec!["runtime.arkhe.local".into(), "gateway.arkhe.local".into()],
        correlated_audit_path: Some(audit_path_b.clone()),
        emergent_policy_budget: EmergentPolicyBudget::default(),
    };
    let coord_b = FederationCoordinator::try_new_production(cfg_b, None)
        .expect("Hub B deve inicializar em modo de produção");
    let (shutdown_b_tx, shutdown_b_rx) = tokio::sync::watch::channel(false);
    let (hub_b_q_addr, hub_b_q_handle) = coord_b
        .spawn_quarantine_grpc_server(shutdown_b_rx)
        .await
        .expect("Hub B deve subir servidor de quarentena")
        .expect("servidor de quarentena do Hub B deve estar ativo");

    // 2. Reserva e libera uma porta local para simular Hub C inalcançável durante o fan-out.
    let unreachable_hub_c_addr = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    };

    // 3. Sobe Hub A apontando para Hub B (online) e Hub C (offline) com correlated_audit_path.
    let cfg_a = FederationConfig {
        instance_id: "runtime-hub-a".into(),
        region_id: "us-east-1".into(),
        regional_hubs: vec![
            dummy_hub_endpoint(
                "hub-b",
                "eu-west-1",
                70,
                Some(format!("https://{hub_b_q_addr}")),
                Some("runtime.arkhe.local".into()),
                rt_key_b.clone(),
            ),
            dummy_hub_endpoint(
                "hub-c",
                "ap-south-1",
                80,
                Some(format!("https://{unreachable_hub_c_addr}")),
                Some("runtime.arkhe.local".into()),
                rt_key_c.clone(),
            ),
        ],
        quorum_k: 2,
        quorum_n: 2,
        trusted_quarantine_signers: vec![gateway_key.verifying_key()],
        gateway_verifying_key: gateway_key.verifying_key(),
        runtime_signing_key: rt_key_a.clone(),
        mtls: mtls_runtime.clone(),
        tenant_id: "tenant-quarantine-reconcile".into(),
        rpc_timeout: Duration::from_millis(500),
        quarantine_listen_addr: Some("127.0.0.1:0".parse().unwrap()),
        quarantine_allowed_peers: vec!["runtime.arkhe.local".into(), "gateway.arkhe.local".into()],
        correlated_audit_path: Some(audit_path_a.clone()),
        emergent_policy_budget: EmergentPolicyBudget::default(),
    };
    let coord_a = FederationCoordinator::try_new_production(cfg_a.clone(), None)
        .expect("Hub A deve inicializar com ledger durável de reconciliação");
    let (shutdown_a_tx, shutdown_a_rx) = tokio::sync::watch::channel(false);
    let (hub_a_q_addr, hub_a_q_handle) = coord_a
        .spawn_quarantine_grpc_server(shutdown_a_rx)
        .await
        .expect("Hub A deve subir servidor de quarentena")
        .expect("servidor de quarentena do Hub A deve estar ativo");

    // 4. Envia CoherenceReport assinado abaixo do limiar para Hub A -> fan-out parcial (Hub B OK, Hub C falha).
    let ch = Endpoint::from_shared(format!("https://{hub_a_q_addr}"))
        .unwrap()
        .tls_config(cfg_a.mtls.client_tls_config("runtime.arkhe.local"))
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
        coherence_score_e6: 280_000,
        threshold_e6: 750_000,
        circuit_breaker_tripped: false,
        reported_at_unix: now_unix,
        reason: "partial peer failure quarantine test".into(),
        canonical_digest: Vec::new(),
        signer_public_key: Vec::new(),
        signature: Vec::new(),
        acal_attestation: None,
        ood_hold_state: arkhe_federation_proto::OodHoldState::OodHold as i32,
    };
    sign_coherence_report(&mut report, &gateway_key);

    let ack = client
        .report_coherence(report)
        .await
        .expect(
            "report_coherence com falha parcial deve ativar quarentena e registrar reconciliação",
        )
        .into_inner();
    assert!(ack.quarantine_active);
    verify_quarantine_ack(&ack, &rt_key_a.verifying_key()).unwrap();

    // Hub B (online) recebeu e aplicou a quarentena.
    assert!(
        coord_b.active_quarantine(now_unix).is_some(),
        "Hub B online deve ter aplicado a NetworkQuarantineOrder via fan-out"
    );

    // Antes do restart, Hub A mantém a pendência em RECONCILIATION_REQUIRED com Hub C em failed_peers.
    let pending_before = coord_a
        .pending_quarantine_reconciliations()
        .expect("consulta de pendências antes do restart deve suceder");
    assert_eq!(pending_before.len(), 1);
    assert_eq!(pending_before[0].order_id, ack.order_id);
    assert_eq!(
        pending_before[0].state,
        EffectLedgerState::ReconciliationRequired
    );
    assert_eq!(pending_before[0].target_peers, vec!["hub-b", "hub-c"]);
    assert_eq!(pending_before[0].acked_peers, vec!["hub-b"]);
    assert_eq!(pending_before[0].failed_peers.len(), 1);
    assert_eq!(pending_before[0].failed_peers[0].hub_id, "hub-c");

    // 5. Simula restart completo do Hub A (encerra servidor, descarta coordenador e recria do disco).
    let _ = shutdown_a_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), hub_a_q_handle).await;
    drop(coord_a);

    let coord_a_restarted = FederationCoordinator::try_new_production(cfg_a.clone(), None).expect(
        "Hub A reiniciado deve reidratar ledger de reconciliação acoplado ao correlated_audit_path",
    );

    // Quarentena ativa deve permanecer reidratada após o restart.
    let rehydrated_active = coord_a_restarted
        .active_quarantine(now_unix)
        .expect("quarentena ativa deve sobreviver ao restart via ledger durável");
    assert_eq!(rehydrated_active.order_id, ack.order_id);

    // Pendência de reconciliação (RECONCILIATION_REQUIRED) e peer falho (hub-c) devem sobreviver ao restart.
    let pending_after = coord_a_restarted
        .pending_quarantine_reconciliations()
        .expect("consulta de pendências após restart deve suceder");
    assert_eq!(pending_after.len(), 1);
    assert_eq!(pending_after[0].order_id, ack.order_id);
    assert_eq!(
        pending_after[0].state,
        EffectLedgerState::ReconciliationRequired
    );
    assert_eq!(pending_after[0].target_peers, vec!["hub-b", "hub-c"]);
    assert_eq!(pending_after[0].acked_peers, vec!["hub-b"]);
    assert_eq!(pending_after[0].failed_peers.len(), 1);
    assert_eq!(pending_after[0].failed_peers[0].hub_id, "hub-c");

    // 6. Valida a sequência append-only gravada em disco (Prepare -> Execute -> RECONCILIATION_REQUIRED).
    let ledger_path = derive_quarantine_reconciliation_path(&audit_path_a);
    let entries = read_quarantine_reconciliation_entries(&ledger_path)
        .expect("ledger append-only em disco deve ser legível e íntegro");
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].from_state, None);
    assert_eq!(entries[0].to_state, EffectLedgerState::Prepare);
    assert_eq!(entries[1].from_state, Some(EffectLedgerState::Prepare));
    assert_eq!(entries[1].to_state, EffectLedgerState::Execute);
    assert_eq!(entries[2].from_state, Some(EffectLedgerState::Execute));
    assert_eq!(
        entries[2].to_state,
        EffectLedgerState::ReconciliationRequired
    );
    assert_eq!(entries[2].acked_peers, vec!["hub-b"]);
    assert_eq!(entries[2].failed_peers.len(), 1);
    assert_eq!(entries[2].failed_peers[0].hub_id, "hub-c");

    // 7. Verifica que a reconciliação posterior (ReconciliationRequired -> Commit) limpa a pendência de forma durável.
    coord_a_restarted
        .quarantine_reconciliation_log()
        .transition(
            &ack.order_id,
            EffectLedgerState::Commit,
            vec!["hub-b".into(), "hub-c".into()],
            Vec::new(),
            Some("hub_c_reconciled".into()),
            now_unix + 1,
        )
        .expect("transição ReconciliationRequired -> Commit deve ser aceita");
    assert!(
        coord_a_restarted
            .pending_quarantine_reconciliations()
            .unwrap()
            .is_empty(),
        "após Commit não devem restar pendências"
    );

    let coord_a_after_commit_restart = FederationCoordinator::try_new_production(cfg_a, None)
        .expect("segundo restart após Commit deve reidratar estado terminal");
    assert!(
        coord_a_after_commit_restart
            .pending_quarantine_reconciliations()
            .unwrap()
            .is_empty(),
        "estado Commit deve permanecer terminal após novo restart"
    );
    assert_eq!(
        coord_a_after_commit_restart
            .quarantine_reconciliation_record(&ack.order_id)
            .unwrap()
            .map(|r| r.state),
        Some(EffectLedgerState::Commit)
    );

    // 8. Verifica que o correlated_audit_path permanece criptograficamente íntegro.
    let mut trusted_keys = HashMap::new();
    trusted_keys.insert("runtime-hub-a".to_string(), rt_key_a.verifying_key());
    verify_correlated_audit_log(&audit_path_a, &trusted_keys)
        .expect("correlated_audit_path deve permanecer íntegro e verificável");

    let _ = shutdown_b_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), hub_b_q_handle).await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

//! Testes de consumidor fail-closed do despacho de jobs do `omninode` integrado ao
//! `governance-sidecar` via IPC Unix (`ARKHE-JOB-PROTOCOL-v0.1`, `I-09`, `I-10`, `I-12`, `I-15`).

use arkhe_core::{
    hash_blake3, CallToken, HaltState, JobDescriptor, JobReceipt, JobState, StopConfirmation,
    WorkerTerminationProof,
};
use arkhe_crypto::GatewayTrustPolicy;
use arkhe_p2p_guard::PeerAllowlist;
use ed25519_dalek::SigningKey;
use governance_sidecar::{
    build_sidecar_job_engine, AllowlistAddressChecker, BoxedWardenGate, Ed25519JobProtocolCrypto,
    GovernanceConfig, GovernanceEngine, IpcRequest, IpcResponse, SidecarIpcClient, SidecarServer,
    SqliteWardenJobGate,
};
use libp2p_identity::Keypair;
use omninode_service::server::{OmniNodeRequest, OmniNodeResponse, OmniNodeServer};
use omninode_service::storage::ChunkStorage;
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::oneshot;

const BASE_NOW: u64 = 1_800_100_000;
static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_test_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "arkhe-omninode-job-gate-{label}-{}-{}-{seq}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn deterministic_key(seed: u64) -> SigningKey {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&seed.to_le_bytes());
    SigningKey::from_bytes(&bytes)
}

fn sample_descriptor(job_id: &str) -> JobDescriptor {
    JobDescriptor {
        job_id: job_id.to_owned(),
        requester_did: "did:arkhe:omninode-requester".to_owned(),
        provider_did: "did:arkhe:omninode-provider-01".to_owned(),
        provider_address: "/ip4/10.50.0.10/tcp/4001".to_owned(),
        scope_digest: hash_blake3(format!("omninode-scope:{job_id}").as_bytes()),
        lease_ttl_secs: 120,
    }
}

struct SidecarAndOmniNodeHarness {
    dir: PathBuf,
    sidecar_client: SidecarIpcClient,
    omninode: OmniNodeServer,
    provider_key: SigningKey,
    shutdown_tx: Option<oneshot::Sender<()>>,
    server_handle: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
}

impl SidecarAndOmniNodeHarness {
    async fn start(label: &str) -> Self {
        let dir = unique_test_dir(label);
        let socket_path = dir.join("governance-sidecar.sock");
        let wal_path = dir.join("governance-sidecar.sqlite");

        let sidecar_key = deterministic_key(201);
        let validator_key = deterministic_key(202);
        let operator_key = deterministic_key(203);
        let provider_key = deterministic_key(204);

        let mut validators = HashMap::new();
        validators.insert("validator_0".to_string(), validator_key.verifying_key());
        let mut human_operators = HashMap::new();
        human_operators.insert("operator_0".to_string(), operator_key.verifying_key());

        let gov_engine = GovernanceEngine::new(GovernanceConfig {
            sidecar_signing_key: sidecar_key.clone(),
            validators,
            byzantine_nodes: 0,
            human_operators,
            human_quorum_threshold: 1,
            lease_ttl_secs: 60,
            ledger_path: Some(wal_path.clone()),
            replay_journal_path: None,
            trusted_telemetry_pubkeys: vec![validator_key.verifying_key().to_bytes()],
            policy_manifest: None,
            gateway_policy: GatewayTrustPolicy::default(),
            allowed_weights_dir: None,
        })
        .expect("construir GovernanceEngine");

        let mut checker = AllowlistAddressChecker::new();
        checker.allow_provider("did:arkhe:omninode-provider-01", "/ip4/10.50.0.10/tcp/4001");
        let mut provider_keys = BTreeMap::new();
        provider_keys.insert(
            "did:arkhe:omninode-provider-01".to_owned(),
            provider_key.verifying_key(),
        );
        let crypto =
            Ed25519JobProtocolCrypto::new("omninode-sidecar-issuer", sidecar_key, provider_keys);
        let warden_gate = BoxedWardenGate::new(
            SqliteWardenJobGate::open_sqlite_wal(&wal_path, "governance-sidecar:test")
                .expect("abrir WAL SQLite para revogações de call_token"),
        );
        let job_engine = build_sidecar_job_engine(checker, warden_gate, crypto);

        let sidecar = SidecarServer::bind(&socket_path, gov_engine)
            .expect("vincular SidecarServer em socket Unix")
            .with_job_protocol_engine(job_engine);
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let server_handle = tokio::spawn(async move { sidecar.serve(shutdown_rx).await });

        let omninode = OmniNodeServer::new(
            ChunkStorage::new(),
            "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
            Keypair::generate_ed25519(),
            Arc::new(PeerAllowlist::new(Vec::new())),
        )
        .with_governance_sidecar_socket(&socket_path);

        Self {
            dir,
            sidecar_client: SidecarIpcClient::new(&socket_path),
            omninode,
            provider_key,
            shutdown_tx: Some(shutdown_tx),
            server_handle: Some(server_handle),
        }
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.server_handle.take() {
            let _ = handle.await;
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// **Teste negativo de consumidor 1 (Guardrail #1, `I-09`):**
/// `OmniNodeServer` deve bloquear despacho de job quando o `call_token` está ausente,
/// forjado ou quando `CHECK_ADDRESS`/`CALL_TOKEN` não foram emitidos pelo `governance-sidecar`.
#[tokio::test]
async fn neg_omninode_rejects_job_dispatch_without_sidecar_call_token() {
    let harness = SidecarAndOmniNodeHarness::start("neg-no-token").await;
    let desc = sample_descriptor("job-omni-no-token");

    // 1) Despacho sem call_token (None) deve ser rejeitado fail-closed imediatamente.
    let resp_missing = harness
        .omninode
        .handle_request(OmniNodeRequest::DispatchJob {
            job_id: desc.job_id.clone(),
            call_token: None,
            now_unix: Some(BASE_NOW),
        })
        .await;
    assert!(
        matches!(
            resp_missing,
            OmniNodeResponse::Error { ref message } if message.contains("FAIL_CLOSED") && message.contains("call_token")
        ),
        "despacho sem call_token deve falhar fechado, obtido: {resp_missing:?}"
    );

    // 2) Despacho com call_token forjado (sem CHECK_ADDRESS/CALL_TOKEN no sidecar) deve falhar fechado.
    let forged_token = CallToken {
        token_id: "ctok-forged-omninode".to_owned(),
        job_id: desc.job_id.clone(),
        provider_did: desc.provider_did.clone(),
        scope_digest: desc.scope_digest,
        nonce: "nonce-forged-omni".to_owned(),
        issued_at: BASE_NOW,
        expires_at: BASE_NOW + 120,
        issuer_id: "omninode-sidecar-issuer".to_owned(),
        issuer_signature_hex: "00".repeat(64),
    };
    let resp_forged = harness
        .omninode
        .handle_request(OmniNodeRequest::DispatchJob {
            job_id: desc.job_id.clone(),
            call_token: Some(forged_token),
            now_unix: Some(BASE_NOW + 1),
        })
        .await;
    assert!(
        matches!(resp_forged, OmniNodeResponse::Error { ref message } if message.contains("FAIL_CLOSED")),
        "despacho com call_token forjado deve falhar fechado, obtido: {resp_forged:?}"
    );

    harness.shutdown().await;
}

/// **Teste negativo de consumidor 2 (Guardrail #1, `I-15`, `ACK != STOPPED`):**
/// Quando um job despachado recebe `RequestJobHalt` e apenas `AckJobHalt` do worker,
/// ele NUNCA transiciona para `STOPPED` e qualquer tentativa de liquidação (`SettleJob`)
/// no `OmniNodeServer` é rejeitada fail-closed.
#[tokio::test]
async fn neg_omninode_rejects_settlement_when_halt_is_only_acked() {
    let harness = SidecarAndOmniNodeHarness::start("neg-ack-only").await;
    let desc = sample_descriptor("job-omni-ack-only");

    // 1) CHECK_ADDRESS + CALL_TOKEN no governance-sidecar.
    assert!(matches!(
        harness
            .sidecar_client
            .send(&IpcRequest::CheckJobAddress {
                descriptor: desc.clone(),
                now_unix: Some(BASE_NOW),
            })
            .await
            .unwrap(),
        IpcResponse::JobAddressChecked { .. }
    ));
    let token = match harness
        .sidecar_client
        .send(&IpcRequest::IssueJobCallToken {
            job_id: desc.job_id.clone(),
            nonce: "nonce-omni-ack-1".to_owned(),
            now_unix: Some(BASE_NOW + 1),
        })
        .await
        .unwrap()
    {
        IpcResponse::JobCallTokenIssued { token, .. } => token,
        other => panic!("esperado JobCallTokenIssued, obtido: {other:?}"),
    };

    // 2) Despacho legítimo pelo OmniNodeServer.
    let dispatched = harness
        .omninode
        .handle_request(OmniNodeRequest::DispatchJob {
            job_id: desc.job_id.clone(),
            call_token: Some(token.clone()),
            now_unix: Some(BASE_NOW + 2),
        })
        .await;
    assert!(
        matches!(
            dispatched,
            OmniNodeResponse::JobDispatched { ref record } if record.state == JobState::Dispatch
        ),
        "despacho com call_token válido deve ser aceito, obtido: {dispatched:?}"
    );

    // 3) Solicita parada -> HALT_REQUESTED (persiste revogação no WAL).
    let halt_req = harness
        .omninode
        .handle_request(OmniNodeRequest::RequestJobHalt {
            job_id: desc.job_id.clone(),
            reason: "operador acionou parada".to_owned(),
            now_unix: Some(BASE_NOW + 3),
        })
        .await;
    assert!(matches!(
        halt_req,
        OmniNodeResponse::JobHaltRequested { ref record }
            if matches!(record.halt_state, HaltState::HaltRequested { .. }) && !record.is_stopped()
    ));

    // 4) Worker envia apenas HALT_ACK -> NUNCA atinge STOPPED.
    let halt_ack = harness
        .omninode
        .handle_request(OmniNodeRequest::AckJobHalt {
            job_id: desc.job_id.clone(),
            worker_did: desc.provider_did.clone(),
            acked_at: Some(BASE_NOW + 4),
        })
        .await;
    assert!(
        matches!(
            halt_ack,
            OmniNodeResponse::JobHaltAcked { ref record }
                if matches!(record.halt_state, HaltState::HaltAck { .. }) && !record.is_stopped()
        ),
        "HALT_ACK nunca pode transicionar para STOPPED, obtido: {halt_ack:?}"
    );

    // 5) Liquidação com recibo assinado após HALT_ACK deve ser rejeitada fail-closed.
    let receipt = Ed25519JobProtocolCrypto::sign_receipt(
        JobReceipt {
            receipt_id: "rcpt-omni-late-ack".to_owned(),
            job_id: desc.job_id.clone(),
            token_id: token.token_id.clone(),
            provider_did: desc.provider_did.clone(),
            scope_digest: desc.scope_digest,
            result_digest: hash_blake3(b"resultado-tardio-omninode"),
            issued_at: BASE_NOW + 5,
            provider_signature_hex: String::new(),
        },
        &harness.provider_key,
    );
    let settle_resp = harness
        .omninode
        .handle_request(OmniNodeRequest::SettleJob {
            job_id: desc.job_id.clone(),
            receipt,
            now_unix: Some(BASE_NOW + 6),
        })
        .await;
    assert!(
        matches!(
            settle_resp,
            OmniNodeResponse::Error { ref message } if message.contains("revogado") || message.contains("FAIL_CLOSED")
        ),
        "liquidação quando parada está apenas em HALT_ACK deve ser rejeitada, obtido: {settle_resp:?}"
    );

    // 6) Prova assinada de término do worker finalmente promove HALT_ACK -> STOPPED.
    let proof = Ed25519JobProtocolCrypto::sign_termination_proof(
        WorkerTerminationProof {
            job_id: desc.job_id.clone(),
            token_id: token.token_id.clone(),
            worker_did: desc.provider_did.clone(),
            terminated_at: BASE_NOW + 7,
            signature_hex: String::new(),
        },
        &harness.provider_key,
    );
    let stopped_resp = harness
        .omninode
        .handle_request(OmniNodeRequest::ConfirmJobStopped {
            job_id: desc.job_id.clone(),
            confirmation: StopConfirmation::SignedWorkerTermination(proof),
            now_unix: Some(BASE_NOW + 8),
        })
        .await;
    assert!(
        matches!(
            stopped_resp,
            OmniNodeResponse::JobStopped { ref record } if record.is_stopped()
        ),
        "prova assinada de término deve concluir transição para STOPPED, obtido: {stopped_resp:?}"
    );

    harness.shutdown().await;
}

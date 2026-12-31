//! Testes de integração e consumidor P0 para o acoplamento fail-closed de
//! `DID`/assinatura Ed25519, delegação monotônica de `Mandate` (`arkhe-kya`) e
//! W3C Bitstring Status List v1.0 (`arkhe-kya-status`) ao handshake do `omninode`.

use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use arkhe_inference_router::SemanticInferenceRouter;
use arkhe_kya_experimental::{mandate_digest, mandate_payload, Mandate, PROFILE as KYA_PROFILE};
use arkhe_kya_primitives::{did_key, LABEL as KYA_LABEL};
use arkhe_kya_status::{
    binding_payload, list_payload, PassportStatus, SignedStatusList, StatusEnvelope, StatusList,
    StatusPurpose, STATUS_PROFILE,
};
use arkhe_p2p_guard::{P2pGuardPolicy, PeerAdmissionPolicy, PeerAllowlist};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use libp2p_identity::Keypair;
use omninode_service::admission::KyaHandshakeAdmissionPolicy;
use omninode_service::kya_handshake::{
    handshake_payload, DenyAllHandshakeVerifier, KyaHandshakePolicy, KyaStatusAdmissionVerifier,
    PeerAdmissionVerifier, PeerHandshakeCredentials, PeerHandshakeError, RevocationEvidence,
    SignedMandate,
};
use omninode_service::libp2p_transport::send_request;
use omninode_service::server::{OmniNodeConfig, OmniNodeRequest, OmniNodeResponse, OmniNodeServer};
use omninode_service::storage::ChunkStorage;
use omninode_service::{Multiaddr, PeerId};
use tokio::sync::oneshot;

const TEST_AUDIENCE: &str = "arkhe:omninode:p2p:v1";
const TEST_ACTION: &str = "omninode:rpc";
const TEST_CHALLENGE: &str = "omninode-p0-challenge-0123456789abcdef";
const BASE_NOW: u64 = 1_770_000_000;

struct Ed25519Actor {
    signing_key: SigningKey,
    libp2p_keypair: Keypair,
    peer_id: PeerId,
    did: String,
}

impl Ed25519Actor {
    fn from_seed(seed: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        let pubkey = signing_key.verifying_key().to_bytes();
        let did = did_key(&pubkey);
        let mut seed_copy = seed;
        let libp2p_keypair =
            Keypair::ed25519_from_bytes(&mut seed_copy).expect("keypair ed25519 libp2p");
        let peer_id = libp2p_keypair.public().to_peer_id();
        Self {
            signing_key,
            libp2p_keypair,
            peer_id,
            did,
        }
    }

    fn sign_hex(&self, bytes: &[u8]) -> String {
        hex::encode(self.signing_key.sign(bytes).to_bytes())
    }
}

fn encode_bsl_bitstring(revoked_indices: &[u32]) -> String {
    let mut raw = vec![0u8; 16 * 1024];
    for &idx in revoked_indices {
        let byte_idx = (idx as usize) / 8;
        let bit_mask = 0x80u8 >> (idx % 8);
        raw[byte_idx] |= bit_mask;
    }
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(&raw).expect("comprimir bitstring BSL");
    let compressed = gzip.finish().expect("finalizar gzip BSL");
    format!("u{}", URL_SAFE_NO_PAD.encode(compressed))
}

fn build_mandate(
    principal_did: &str,
    agent_did: &str,
    actions: &[&str],
    not_before: u64,
    expires_at: u64,
) -> Mandate {
    Mandate {
        profile: KYA_PROFILE.to_string(),
        label: KYA_LABEL.to_string(),
        principal_did: principal_did.to_string(),
        agent_id: agent_did.to_string(),
        audience: TEST_AUDIENCE.to_string(),
        actions: actions.iter().map(|s| (*s).to_string()).collect(),
        not_before,
        expires_at,
    }
}

struct BslSnapshotSpec<'a> {
    purpose: StatusPurpose,
    list_id: &'a str,
    index: u32,
    sequence: u32,
    valid_from: u64,
    valid_until: u64,
    bit_set: bool,
}

fn build_status_envelope(
    issuer: &Ed25519Actor,
    mandate: &Mandate,
    spec: BslSnapshotSpec<'_>,
) -> StatusEnvelope {
    let digest = mandate_digest(mandate).expect("digest do mandato");
    let binding = PassportStatus {
        profile: STATUS_PROFILE.to_string(),
        label: KYA_LABEL.to_string(),
        issuer: issuer.did.clone(),
        passport_digest: digest,
        status_list_credential: spec.list_id.to_string(),
        status_list_index: spec.index,
        status_purpose: spec.purpose,
    };
    let binding_signature = issuer.sign_hex(&binding_payload(&binding).expect("binding payload"));
    let revoked = if spec.bit_set {
        vec![spec.index]
    } else {
        Vec::new()
    };
    let list = StatusList {
        profile: STATUS_PROFILE.to_string(),
        label: KYA_LABEL.to_string(),
        id: spec.list_id.to_string(),
        issuer: issuer.did.clone(),
        status_purpose: spec.purpose,
        sequence: spec.sequence,
        valid_from: spec.valid_from,
        valid_until: spec.valid_until,
        encoded_list: encode_bsl_bitstring(&revoked),
    };
    let list_signature = issuer.sign_hex(&list_payload(&list).expect("list payload"));
    StatusEnvelope {
        binding,
        binding_signature,
        status_list: Some(SignedStatusList {
            list,
            signature: list_signature,
        }),
    }
}

fn build_valid_credentials(
    principal: &Ed25519Actor,
    peer: &Ed25519Actor,
    now: u64,
    sequence: u32,
    bsl_valid_from: u64,
    bsl_valid_until: u64,
    revoked: bool,
) -> PeerHandshakeCredentials {
    let mandate = build_mandate(
        &principal.did,
        &peer.did,
        &[TEST_ACTION, "omninode:chunk"],
        now.saturating_sub(60),
        now + 600,
    );
    let principal_signature =
        principal.sign_hex(&mandate_payload(&mandate).expect("mandate payload"));
    let digest = mandate_digest(&mandate).expect("mandate digest");
    let hs_bytes = handshake_payload(
        &peer.peer_id,
        &peer.did,
        &mandate.principal_did,
        &digest,
        TEST_CHALLENGE,
        now,
    )
    .expect("handshake payload");
    let handshake_signature = peer.sign_hex(&hs_bytes);
    let status_env = build_status_envelope(
        principal,
        &mandate,
        BslSnapshotSpec {
            purpose: StatusPurpose::Revocation,
            list_id: "https://status.arkhe.test/revocation/v1",
            index: 42,
            sequence,
            valid_from: bsl_valid_from,
            valid_until: bsl_valid_until,
            bit_set: revoked,
        },
    );
    PeerHandshakeCredentials {
        agent_did: peer.did.clone(),
        challenge: TEST_CHALLENGE.to_string(),
        issued_at: now,
        handshake_signature,
        mandate,
        principal_signature,
        delegation_chain: Vec::new(),
        revocation_evidence: RevocationEvidence::BitstringStatusList(Box::new(status_env)),
        suspension_status: None,
    }
}

fn build_policy(principal: &Ed25519Actor) -> KyaHandshakePolicy {
    let mut policy = KyaHandshakePolicy::fail_closed(TEST_AUDIENCE, TEST_ACTION);
    policy.trusted_principals.push(principal.did.clone());
    policy.trusted_status_issuers.push(principal.did.clone());
    policy.minimum_status_sequence = 1;
    policy.max_status_age_seconds = 300;
    policy.max_handshake_age_seconds = 300;
    policy
}

async fn spawn_kya_omninode(
    admitted_peers: Vec<PeerId>,
    verifier: Arc<dyn PeerAdmissionVerifier>,
) -> (
    PeerId,
    Multiaddr,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let server_identity = Keypair::generate_ed25519();
    let admission = Arc::new(PeerAllowlist::new(admitted_peers));
    let server = OmniNodeServer::with_libp2p(
        ChunkStorage::new(),
        "/ip4/127.0.0.1/tcp/0".parse().expect("loopback multiaddr"),
        server_identity,
        SemanticInferenceRouter::new(),
        OmniNodeConfig::default(),
        admission,
        P2pGuardPolicy::default(),
    )
    .with_handshake_verifier(verifier);

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let (bound_tx, bound_rx) = oneshot::channel();
    let server_task =
        tokio::spawn(async move { server.serve_until_with_addr(shutdown_rx, bound_tx).await });
    let (peer_id, addr) = bound_rx.await.expect("omninode bound");
    (peer_id, addr, shutdown_tx, server_task)
}

#[tokio::test]
async fn neg_p0_unsigned_or_forged_peer_handshake_must_reject() {
    let principal = Ed25519Actor::from_seed([1u8; 32]);
    let peer = Ed25519Actor::from_seed([2u8; 32]);
    let impostor = Ed25519Actor::from_seed([3u8; 32]);

    let verifier =
        Arc::new(KyaStatusAdmissionVerifier::new(build_policy(&principal)).with_clock(|| BASE_NOW));
    let (server_peer_id, addr, shutdown_tx, server_task) =
        spawn_kya_omninode(vec![peer.peer_id, impostor.peer_id], verifier.clone()).await;

    // 1. Peer tentando RPC sem completar handshake P0 deve ser desconectado (fail-closed).
    let unauthenticated_rpc = send_request(
        &peer.libp2p_keypair,
        server_peer_id,
        addr.clone(),
        &OmniNodeRequest::ChainStatus,
    )
    .await;
    assert!(
        unauthenticated_rpc.is_err(),
        "RPC sem handshake P0 deve ser rejeitada e desconectada"
    );

    // 2. Handshake sem assinatura (vazia) deve falhar fechado.
    let mut unsigned_creds = build_valid_credentials(
        &principal,
        &peer,
        BASE_NOW,
        1,
        BASE_NOW - 10,
        BASE_NOW + 300,
        false,
    );
    unsigned_creds.handshake_signature.clear();
    assert!(matches!(
        verifier.verify_peer_handshake(&peer.peer_id, &unsigned_creds),
        Err(PeerHandshakeError::InvalidHandshakeSignature { .. })
    ));
    let resp = send_request(
        &peer.libp2p_keypair,
        server_peer_id,
        addr.clone(),
        &OmniNodeRequest::PeerHandshake {
            credentials: Box::new(unsigned_creds),
        },
    )
    .await
    .expect("resposta de erro de handshake");
    assert!(
        matches!(resp, OmniNodeResponse::Error { .. }),
        "handshake sem assinatura deve retornar erro, obtido: {resp:?}"
    );

    // 3. Handshake com assinatura forjada (assinada por outra chave) deve falhar fechado.
    let mut forged_creds = build_valid_credentials(
        &principal,
        &peer,
        BASE_NOW,
        1,
        BASE_NOW - 10,
        BASE_NOW + 300,
        false,
    );
    let digest = mandate_digest(&forged_creds.mandate).expect("digest");
    let hs_bytes = handshake_payload(
        &peer.peer_id,
        &peer.did,
        &forged_creds.mandate.principal_did,
        &digest,
        TEST_CHALLENGE,
        BASE_NOW,
    )
    .expect("payload");
    forged_creds.handshake_signature = impostor.sign_hex(&hs_bytes);
    assert!(matches!(
        verifier.verify_peer_handshake(&peer.peer_id, &forged_creds),
        Err(PeerHandshakeError::InvalidHandshakeSignature { .. })
    ));

    // 4. Impostor apresentando DID válido de outro peer deve falhar com PeerDidMismatch.
    let stolen_creds = build_valid_credentials(
        &principal,
        &peer,
        BASE_NOW,
        1,
        BASE_NOW - 10,
        BASE_NOW + 300,
        false,
    );
    assert!(matches!(
        verifier.verify_peer_handshake(&impostor.peer_id, &stolen_creds),
        Err(PeerHandshakeError::PeerDidMismatch { .. })
    ));
    let stolen_resp = send_request(
        &impostor.libp2p_keypair,
        server_peer_id,
        addr.clone(),
        &OmniNodeRequest::PeerHandshake {
            credentials: Box::new(stolen_creds),
        },
    )
    .await
    .expect("resposta de erro para DID divergente");
    assert!(matches!(stolen_resp, OmniNodeResponse::Error { .. }));

    // 5. Mandato com assinatura forjada do principal deve falhar fechado.
    let mut forged_mandate = build_valid_credentials(
        &principal,
        &peer,
        BASE_NOW,
        1,
        BASE_NOW - 10,
        BASE_NOW + 300,
        false,
    );
    forged_mandate.principal_signature =
        impostor.sign_hex(&mandate_payload(&forged_mandate.mandate).expect("payload"));
    assert!(matches!(
        verifier.verify_peer_handshake(&peer.peer_id, &forged_mandate),
        Err(PeerHandshakeError::InvalidMandateSignature { .. })
    ));

    // 6. DenyAllHandshakeVerifier falha fechado por padrão.
    assert_eq!(
        DenyAllHandshakeVerifier.verify_peer_handshake(&peer.peer_id, &forged_mandate),
        Err(PeerHandshakeError::VerifierNotConfigured)
    );

    // Após todas as tentativas inválidas, o peer ainda não está admitido para RPC.
    let still_rejected = send_request(
        &peer.libp2p_keypair,
        server_peer_id,
        addr,
        &OmniNodeRequest::ChainStatus,
    )
    .await;
    assert!(
        still_rejected.is_err(),
        "peer com handshakes rejeitados não pode executar RPC"
    );

    let _ = shutdown_tx.send(());
    server_task.await.expect("join").expect("clean shutdown");
}

#[tokio::test]
async fn neg_p0_revoked_or_escalated_mandate_must_fail_closed() {
    let root_principal = Ed25519Actor::from_seed([10u8; 32]);
    let intermediate = Ed25519Actor::from_seed([11u8; 32]);
    let leaf_peer = Ed25519Actor::from_seed([12u8; 32]);

    let verifier = Arc::new(
        KyaStatusAdmissionVerifier::new(build_policy(&root_principal)).with_clock(|| BASE_NOW),
    );
    let (server_peer_id, addr, shutdown_tx, server_task) =
        spawn_kya_omninode(vec![leaf_peer.peer_id], verifier.clone()).await;

    // 1. Índice revogado na W3C Bitstring Status List v1.0 deve falhar fechado.
    let revoked_creds = build_valid_credentials(
        &root_principal,
        &leaf_peer,
        BASE_NOW,
        2,
        BASE_NOW - 10,
        BASE_NOW + 300,
        true,
    );
    assert_eq!(
        verifier.verify_peer_handshake(&leaf_peer.peer_id, &revoked_creds),
        Err(PeerHandshakeError::CredentialRevoked)
    );
    let revoked_resp = send_request(
        &leaf_peer.libp2p_keypair,
        server_peer_id,
        addr.clone(),
        &OmniNodeRequest::PeerHandshake {
            credentials: Box::new(revoked_creds),
        },
    )
    .await
    .expect("resposta de erro para credencial revogada");
    assert!(matches!(revoked_resp, OmniNodeResponse::Error { .. }));

    // 2. Índice suspenso na BSL v1.0 de suspensão deve falhar fechado.
    let mut suspended_creds = build_valid_credentials(
        &root_principal,
        &leaf_peer,
        BASE_NOW,
        2,
        BASE_NOW - 10,
        BASE_NOW + 300,
        false,
    );
    suspended_creds.suspension_status = Some(build_status_envelope(
        &root_principal,
        &suspended_creds.mandate,
        BslSnapshotSpec {
            purpose: StatusPurpose::Suspension,
            list_id: "https://status.arkhe.test/suspension/v1",
            index: 7,
            sequence: 2,
            valid_from: BASE_NOW - 10,
            valid_until: BASE_NOW + 300,
            bit_set: true,
        },
    ));
    assert_eq!(
        verifier.verify_peer_handshake(&leaf_peer.peer_id, &suspended_creds),
        Err(PeerHandshakeError::CredentialSuspended)
    );

    // 3. Ausência de status-list e CRL parcial (somente-inclusão) devem falhar fechado.
    let mut missing_list_creds = build_valid_credentials(
        &root_principal,
        &leaf_peer,
        BASE_NOW,
        2,
        BASE_NOW - 10,
        BASE_NOW + 300,
        false,
    );
    missing_list_creds.revocation_evidence = RevocationEvidence::Missing;
    assert_eq!(
        verifier.verify_peer_handshake(&leaf_peer.peer_id, &missing_list_creds),
        Err(PeerHandshakeError::MissingStatusList)
    );

    let mut partial_crl_creds = build_valid_credentials(
        &root_principal,
        &leaf_peer,
        BASE_NOW,
        2,
        BASE_NOW - 10,
        BASE_NOW + 300,
        false,
    );
    partial_crl_creds.revocation_evidence = RevocationEvidence::PartialCrlInclusionOnly {
        issuer: root_principal.did.clone(),
        revoked_entries: vec!["some-other-digest".to_string()],
    };
    assert_eq!(
        verifier.verify_peer_handshake(&leaf_peer.peer_id, &partial_crl_creds),
        Err(PeerHandshakeError::PartialCrlNotAccepted)
    );

    // 4. Delegação de Mandate com ampliação de escopo (child inclui ação ausente no pai).
    let parent_mandate = build_mandate(
        &root_principal.did,
        &intermediate.did,
        &[TEST_ACTION],
        BASE_NOW - 100,
        BASE_NOW + 500,
    );
    let parent_sig = root_principal.sign_hex(&mandate_payload(&parent_mandate).expect("parent"));

    let escalated_scope_child = build_mandate(
        &intermediate.did,
        &leaf_peer.did,
        &[TEST_ACTION, "governance:slash"],
        BASE_NOW - 50,
        BASE_NOW + 400,
    );
    let child_scope_sig =
        intermediate.sign_hex(&mandate_payload(&escalated_scope_child).expect("child"));
    let child_scope_digest = mandate_digest(&escalated_scope_child).expect("digest");
    let child_scope_hs = leaf_peer.sign_hex(
        &handshake_payload(
            &leaf_peer.peer_id,
            &leaf_peer.did,
            &escalated_scope_child.principal_did,
            &child_scope_digest,
            TEST_CHALLENGE,
            BASE_NOW,
        )
        .expect("hs"),
    );
    let child_scope_bsl = build_status_envelope(
        &root_principal,
        &escalated_scope_child,
        BslSnapshotSpec {
            purpose: StatusPurpose::Revocation,
            list_id: "https://status.arkhe.test/revocation/v1",
            index: 5,
            sequence: 2,
            valid_from: BASE_NOW - 10,
            valid_until: BASE_NOW + 300,
            bit_set: false,
        },
    );
    let escalated_scope_creds = PeerHandshakeCredentials {
        agent_did: leaf_peer.did.clone(),
        challenge: TEST_CHALLENGE.to_string(),
        issued_at: BASE_NOW,
        handshake_signature: child_scope_hs,
        mandate: escalated_scope_child,
        principal_signature: child_scope_sig,
        delegation_chain: vec![SignedMandate {
            mandate: parent_mandate.clone(),
            principal_signature: parent_sig.clone(),
        }],
        revocation_evidence: RevocationEvidence::BitstringStatusList(Box::new(child_scope_bsl)),
        suspension_status: None,
    };
    assert!(matches!(
        verifier.verify_peer_handshake(&leaf_peer.peer_id, &escalated_scope_creds),
        Err(PeerHandshakeError::MandateScopeEscalation { ref child_action, .. })
            if child_action == "governance:slash"
    ));

    // 5. Delegação de Mandate com ampliação de TTL (child.expires_at > parent.expires_at).
    let escalated_ttl_child = build_mandate(
        &intermediate.did,
        &leaf_peer.did,
        &[TEST_ACTION],
        BASE_NOW - 50,
        BASE_NOW + 501, // excede parent.expires_at (BASE_NOW + 500)
    );
    let child_ttl_sig =
        intermediate.sign_hex(&mandate_payload(&escalated_ttl_child).expect("child ttl"));
    let child_ttl_digest = mandate_digest(&escalated_ttl_child).expect("digest ttl");
    let child_ttl_hs = leaf_peer.sign_hex(
        &handshake_payload(
            &leaf_peer.peer_id,
            &leaf_peer.did,
            &escalated_ttl_child.principal_did,
            &child_ttl_digest,
            TEST_CHALLENGE,
            BASE_NOW,
        )
        .expect("hs ttl"),
    );
    let child_ttl_bsl = build_status_envelope(
        &root_principal,
        &escalated_ttl_child,
        BslSnapshotSpec {
            purpose: StatusPurpose::Revocation,
            list_id: "https://status.arkhe.test/revocation/v1",
            index: 6,
            sequence: 2,
            valid_from: BASE_NOW - 10,
            valid_until: BASE_NOW + 300,
            bit_set: false,
        },
    );
    let escalated_ttl_creds = PeerHandshakeCredentials {
        agent_did: leaf_peer.did.clone(),
        challenge: TEST_CHALLENGE.to_string(),
        issued_at: BASE_NOW,
        handshake_signature: child_ttl_hs,
        mandate: escalated_ttl_child,
        principal_signature: child_ttl_sig,
        delegation_chain: vec![SignedMandate {
            mandate: parent_mandate,
            principal_signature: parent_sig,
        }],
        revocation_evidence: RevocationEvidence::BitstringStatusList(Box::new(child_ttl_bsl)),
        suspension_status: None,
    };
    assert!(matches!(
        verifier.verify_peer_handshake(&leaf_peer.peer_id, &escalated_ttl_creds),
        Err(PeerHandshakeError::MandateTtlEscalation { .. })
    ));

    // O peer jamais foi admitido em nenhuma das tentativas.
    let rpc_err = send_request(
        &leaf_peer.libp2p_keypair,
        server_peer_id,
        addr,
        &OmniNodeRequest::ChainStatus,
    )
    .await;
    assert!(rpc_err.is_err());

    let _ = shutdown_tx.send(());
    server_task.await.expect("join").expect("clean shutdown");
}

#[tokio::test]
async fn neg_p0_expired_bsl_must_fail_closed() {
    let principal = Ed25519Actor::from_seed([20u8; 32]);
    let peer = Ed25519Actor::from_seed([21u8; 32]);

    let clock_now = Arc::new(AtomicU64::new(BASE_NOW));
    let clock_ref = Arc::clone(&clock_now);
    let verifier = Arc::new(
        KyaStatusAdmissionVerifier::new(build_policy(&principal))
            .with_clock(move || clock_ref.load(Ordering::SeqCst)),
    );
    let (server_peer_id, addr, shutdown_tx, server_task) =
        spawn_kya_omninode(vec![peer.peer_id], verifier.clone()).await;

    // 1. BSL expirada (valid_until <= now) deve falhar fechado.
    let expired_bsl = build_valid_credentials(
        &principal,
        &peer,
        BASE_NOW,
        5,
        BASE_NOW - 200,
        BASE_NOW, // now >= valid_until => expirada
        false,
    );
    assert!(matches!(
        verifier.verify_peer_handshake(&peer.peer_id, &expired_bsl),
        Err(PeerHandshakeError::ExpiredOrStaleStatusList { .. })
    ));
    let expired_resp = send_request(
        &peer.libp2p_keypair,
        server_peer_id,
        addr.clone(),
        &OmniNodeRequest::PeerHandshake {
            credentials: Box::new(expired_bsl),
        },
    )
    .await
    .expect("resposta de erro para BSL expirada");
    assert!(matches!(expired_resp, OmniNodeResponse::Error { .. }));

    // 2. BSL com valid_from no futuro (now < valid_from) deve falhar fechado.
    let future_bsl = build_valid_credentials(
        &principal,
        &peer,
        BASE_NOW,
        5,
        BASE_NOW + 1,
        BASE_NOW + 300,
        false,
    );
    assert!(matches!(
        verifier.verify_peer_handshake(&peer.peer_id, &future_bsl),
        Err(PeerHandshakeError::ExpiredOrStaleStatusList { .. })
    ));

    // 3. BSL com status_list = None no envelope deve falhar fechado com MissingStatusList.
    let mut absent_list = build_valid_credentials(
        &principal,
        &peer,
        BASE_NOW,
        5,
        BASE_NOW - 10,
        BASE_NOW + 300,
        false,
    );
    if let RevocationEvidence::BitstringStatusList(ref mut env) = absent_list.revocation_evidence {
        env.status_list = None;
    }
    assert_eq!(
        verifier.verify_peer_handshake(&peer.peer_id, &absent_list),
        Err(PeerHandshakeError::MissingStatusList)
    );

    // 4. Admitir com BSL válida (sequence=10, valid_until=BASE_NOW+120), depois testar rollback de sequence
    //    e expiração automática quando o relógio ultrapassa valid_until.
    let valid_seq10 = build_valid_credentials(
        &principal,
        &peer,
        BASE_NOW,
        10,
        BASE_NOW - 10,
        BASE_NOW + 120,
        false,
    );
    let admit_resp = send_request(
        &peer.libp2p_keypair,
        server_peer_id,
        addr.clone(),
        &OmniNodeRequest::PeerHandshake {
            credentials: Box::new(valid_seq10),
        },
    )
    .await
    .expect("handshake válido");
    assert!(matches!(
        admit_resp,
        OmniNodeResponse::HandshakeAdmitted { .. }
    ));

    // Rollback de sequence (sequence=9 < highest_seen=10) deve ser rejeitado fail-closed.
    let rollback_seq9 = build_valid_credentials(
        &principal,
        &peer,
        BASE_NOW,
        9,
        BASE_NOW - 10,
        BASE_NOW + 120,
        false,
    );
    assert!(matches!(
        verifier.verify_peer_handshake(&peer.peer_id, &rollback_seq9),
        Err(PeerHandshakeError::StatusListRollbackOrMismatch { .. })
    ));

    // Enquanto dentro da janela [valid_from, valid_until), RPC funciona.
    let ok_status = send_request(
        &peer.libp2p_keypair,
        server_peer_id,
        addr.clone(),
        &OmniNodeRequest::ChainStatus,
    )
    .await
    .expect("RPC admitida dentro da janela BSL");
    assert!(matches!(ok_status, OmniNodeResponse::ChainStatus { .. }));

    // Avançar o relógio para além de valid_until: sessão expira e falha fechado!
    clock_now.store(BASE_NOW + 120, Ordering::SeqCst);
    let expired_rpc = send_request(
        &peer.libp2p_keypair,
        server_peer_id,
        addr,
        &OmniNodeRequest::ChainStatus,
    )
    .await;
    assert!(
        expired_rpc.is_err(),
        "RPC após expiração de valid_until da BSL deve ser rejeitada (fail-closed)"
    );

    let _ = shutdown_tx.send(());
    server_task.await.expect("join").expect("clean shutdown");
}

#[tokio::test]
async fn pos_p0_valid_did_monotonic_delegation_and_bsl_admits_peer_over_libp2p() {
    let root_principal = Ed25519Actor::from_seed([30u8; 32]);
    let intermediate = Ed25519Actor::from_seed([31u8; 32]);
    let leaf_peer = Ed25519Actor::from_seed([32u8; 32]);

    let mut policy = build_policy(&root_principal);
    policy.require_suspension_check = true;
    let verifier = Arc::new(KyaStatusAdmissionVerifier::new(policy).with_clock(|| BASE_NOW));

    // Cadeia de delegação monotônica: root -> intermediate -> leaf_peer (escopo e TTL estritamente reduzidos).
    let parent_mandate = build_mandate(
        &root_principal.did,
        &intermediate.did,
        &[TEST_ACTION, "omninode:chunk"],
        BASE_NOW - 120,
        BASE_NOW + 600,
    );
    let parent_sig = root_principal.sign_hex(&mandate_payload(&parent_mandate).expect("parent"));

    let leaf_mandate = build_mandate(
        &intermediate.did,
        &leaf_peer.did,
        &[TEST_ACTION],
        BASE_NOW - 60,
        BASE_NOW + 300,
    );
    let leaf_sig = intermediate.sign_hex(&mandate_payload(&leaf_mandate).expect("leaf"));
    let leaf_digest = mandate_digest(&leaf_mandate).expect("leaf digest");
    let hs_sig = leaf_peer.sign_hex(
        &handshake_payload(
            &leaf_peer.peer_id,
            &leaf_peer.did,
            &leaf_mandate.principal_did,
            &leaf_digest,
            TEST_CHALLENGE,
            BASE_NOW,
        )
        .expect("hs payload"),
    );

    let rev_env = build_status_envelope(
        &root_principal,
        &leaf_mandate,
        BslSnapshotSpec {
            purpose: StatusPurpose::Revocation,
            list_id: "https://status.arkhe.test/revocation/v1",
            index: 100,
            sequence: 4,
            valid_from: BASE_NOW - 20,
            valid_until: BASE_NOW + 200,
            bit_set: false,
        },
    );
    let susp_env = build_status_envelope(
        &root_principal,
        &leaf_mandate,
        BslSnapshotSpec {
            purpose: StatusPurpose::Suspension,
            list_id: "https://status.arkhe.test/suspension/v1",
            index: 100,
            sequence: 4,
            valid_from: BASE_NOW - 20,
            valid_until: BASE_NOW + 250,
            bit_set: false,
        },
    );

    let creds = PeerHandshakeCredentials {
        agent_did: leaf_peer.did.clone(),
        challenge: TEST_CHALLENGE.to_string(),
        issued_at: BASE_NOW,
        handshake_signature: hs_sig,
        mandate: leaf_mandate,
        principal_signature: leaf_sig,
        delegation_chain: vec![SignedMandate {
            mandate: parent_mandate,
            principal_signature: parent_sig,
        }],
        revocation_evidence: RevocationEvidence::BitstringStatusList(Box::new(rev_env)),
        suspension_status: Some(susp_env),
    };

    // 1. Validar composição via KyaHandshakeAdmissionPolicy.
    let composed = KyaHandshakeAdmissionPolicy::new(
        Arc::new(PeerAllowlist::new([leaf_peer.peer_id])),
        verifier.clone(),
    );
    assert!(
        composed.check_peer(&leaf_peer.peer_id).is_err(),
        "política composta deve iniciar fail-closed antes do handshake"
    );
    let admitted = composed
        .verify_and_admit(&leaf_peer.peer_id, &creds)
        .expect("handshake válido com delegação monotônica deve ser admitido");
    assert_eq!(admitted.agent_did, leaf_peer.did);
    assert_eq!(admitted.root_principal_did, root_principal.did);
    assert_eq!(admitted.status_sequence, 4);
    assert_eq!(admitted.expires_at_unix_secs, BASE_NOW + 200);
    assert_eq!(composed.check_peer(&leaf_peer.peer_id), Ok(()));

    // 2. Validar E2E sobre o transporte libp2p real do OmniNodeServer.
    let (server_peer_id, addr, shutdown_tx, server_task) =
        spawn_kya_omninode(vec![leaf_peer.peer_id], verifier).await;

    let hs_resp = send_request(
        &leaf_peer.libp2p_keypair,
        server_peer_id,
        addr.clone(),
        &OmniNodeRequest::PeerHandshake {
            credentials: Box::new(creds),
        },
    )
    .await
    .expect("handshake P0 sobre libp2p");
    match hs_resp {
        OmniNodeResponse::HandshakeAdmitted { admission } => {
            assert_eq!(admission.peer_id, leaf_peer.peer_id.to_string());
            assert_eq!(admission.status_sequence, 4);
            assert_eq!(admission.expires_at_unix_secs, BASE_NOW + 200);
        }
        other => panic!("esperado HandshakeAdmitted, obtido: {other:?}"),
    }

    let status_resp = send_request(
        &leaf_peer.libp2p_keypair,
        server_peer_id,
        addr,
        &OmniNodeRequest::ChainStatus,
    )
    .await
    .expect("ChainStatus após handshake P0 válido");
    assert!(matches!(
        status_resp,
        OmniNodeResponse::ChainStatus { chain_len: 0, .. }
    ));

    let _ = shutdown_tx.send(());
    server_task.await.expect("join").expect("clean shutdown");
}

fn free_loopback_addr() -> std::net::SocketAddr {
    let listener =
        std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port");
    listener.local_addr().expect("local addr")
}

fn unique_temp_dir(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-omninode-kya-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("relógio do sistema válido")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("criar diretório temporário");
    dir
}

async fn http_get_json(
    addr: std::net::SocketAddr,
    path: &str,
) -> std::io::Result<(u16, serde_json::Value)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await?;
    let Some((head, body)) = raw.split_once("\r\n\r\n") else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "resposta HTTP incompleta",
        ));
    };
    let status: u16 = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "status HTTP inválido")
        })?;
    let json: serde_json::Value = serde_json::from_str(body.trim())
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err.to_string()))?;
    Ok((status, json))
}

async fn wait_for_readyz(addr: std::net::SocketAddr, timeout: std::time::Duration) {
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        if let Ok((200, _)) = http_get_json(addr, "/readyz").await {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("omninode não ficou pronto em /readyz dentro de {timeout:?}");
}

fn terminate_child(child: &mut std::process::Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn kya_handshake_policy_from_env_parses_and_fails_closed() {
    use omninode_service::kya_handshake::{
        is_production_env_with_lookup, DEFAULT_KYA_EXPECTED_AUDIENCE, DEFAULT_KYA_REQUIRED_ACTION,
        ENV_KYA_EXPECTED_AUDIENCE, ENV_KYA_MAX_HANDSHAKE_AGE_SECS, ENV_KYA_MAX_STATUS_AGE_SECS,
        ENV_KYA_MIN_STATUS_SEQUENCE, ENV_KYA_REQUIRED_ACTION, ENV_KYA_REQUIRE_SUSPENSION_CHECK,
        ENV_KYA_TRUSTED_PRINCIPALS, ENV_KYA_TRUSTED_STATUS_ISSUERS, ENV_OMNINODE_ENV,
    };
    use std::collections::HashMap;

    let principal = Ed25519Actor::from_seed([41u8; 32]);
    let status_issuer = Ed25519Actor::from_seed([42u8; 32]);

    // 1. Sem OMNINODE_KYA_TRUSTED_PRINCIPALS falha fechado.
    assert!(KyaHandshakePolicy::from_env_with_lookup(|_| Ok(None)).is_err());

    // 2. OMNINODE_KYA_TRUSTED_PRINCIPALS vazia ou com DID inválido falha fechado.
    assert!(KyaHandshakePolicy::from_env_with_lookup(|k| {
        if k == ENV_KYA_TRUSTED_PRINCIPALS {
            Ok(Some("   ".to_string()))
        } else {
            Ok(None)
        }
    })
    .is_err());
    assert!(KyaHandshakePolicy::from_env_with_lookup(|k| {
        if k == ENV_KYA_TRUSTED_PRINCIPALS {
            Ok(Some("did:key:invalid".to_string()))
        } else {
            Ok(None)
        }
    })
    .is_err());

    // 3. Configuração válida completa é carregada com todos os parâmetros.
    let mut env_map: HashMap<&str, String> = HashMap::new();
    env_map.insert(ENV_KYA_TRUSTED_PRINCIPALS, principal.did.clone());
    env_map.insert(ENV_KYA_TRUSTED_STATUS_ISSUERS, status_issuer.did.clone());
    env_map.insert(ENV_KYA_MIN_STATUS_SEQUENCE, "3".to_string());
    env_map.insert(ENV_KYA_MAX_STATUS_AGE_SECS, "240".to_string());
    env_map.insert(ENV_KYA_MAX_HANDSHAKE_AGE_SECS, "180".to_string());
    env_map.insert(ENV_KYA_REQUIRE_SUSPENSION_CHECK, "true".to_string());

    let policy =
        KyaHandshakePolicy::from_env_with_lookup(|k| Ok(env_map.get(k).cloned())).expect("policy");
    assert_eq!(policy.trusted_principals, vec![principal.did.clone()]);
    assert_eq!(policy.trusted_status_issuers, vec![status_issuer.did]);
    assert_eq!(policy.expected_audience, DEFAULT_KYA_EXPECTED_AUDIENCE);
    assert_eq!(policy.required_action, DEFAULT_KYA_REQUIRED_ACTION);
    assert_eq!(policy.minimum_status_sequence, 3);
    assert_eq!(policy.max_status_age_seconds, 240);
    assert_eq!(policy.max_handshake_age_seconds, 180);
    assert!(policy.require_suspension_check);

    // 4. Janela BSL fora de 1..=3600 falha fechado.
    env_map.insert(ENV_KYA_MAX_STATUS_AGE_SECS, "3601".to_string());
    assert!(KyaHandshakePolicy::from_env_with_lookup(|k| Ok(env_map.get(k).cloned())).is_err());
    env_map.insert(ENV_KYA_MAX_STATUS_AGE_SECS, "0".to_string());
    assert!(KyaHandshakePolicy::from_env_with_lookup(|k| Ok(env_map.get(k).cloned())).is_err());

    // 5. Audiência e ação customizadas são aceitas quando válidas.
    env_map.insert(ENV_KYA_MAX_STATUS_AGE_SECS, "300".to_string());
    env_map.insert(ENV_KYA_EXPECTED_AUDIENCE, "arkhe:custom:aud".to_string());
    env_map.insert(ENV_KYA_REQUIRED_ACTION, "omninode:chunk".to_string());
    let custom =
        KyaHandshakePolicy::from_env_with_lookup(|k| Ok(env_map.get(k).cloned())).expect("custom");
    assert_eq!(custom.expected_audience, "arkhe:custom:aud");
    assert_eq!(custom.required_action, "omninode:chunk");

    // 6. Detecção de OMNINODE_ENV=production.
    assert!(!is_production_env_with_lookup(|_| Ok(None)).unwrap());
    assert!(is_production_env_with_lookup(|k| {
        if k == ENV_OMNINODE_ENV {
            Ok(Some("production".to_string()))
        } else {
            Ok(None)
        }
    })
    .unwrap());
    assert!(is_production_env_with_lookup(|k| {
        if k == ENV_OMNINODE_ENV {
            Ok(Some("PRODUCTION".to_string()))
        } else {
            Ok(None)
        }
    })
    .unwrap());
    assert!(!is_production_env_with_lookup(|k| {
        if k == ENV_OMNINODE_ENV {
            Ok(Some("development".to_string()))
        } else {
            Ok(None)
        }
    })
    .unwrap());
}

#[tokio::test]
async fn omninode_cli_rejects_missing_kya_policy_without_dev_opt_out() {
    use std::process::{Command, Stdio};

    let bin = env!("CARGO_BIN_EXE_omninode-service");

    // 1. Sem OMNINODE_KYA_TRUSTED_PRINCIPALS e sem --allow-insecure-no-kya-handshake deve falhar fechado.
    let dir_missing = unique_temp_dir("cli-missing-kya");
    let denied = Command::new(bin)
        .arg("--allow-volatile-state")
        .env("OMNINODE_PORT", "0")
        .env(
            "OMNINODE_IDENTITY_KEY_PATH",
            dir_missing.join("omninode-identity.key"),
        )
        .env("OMNINODE_HEALTH_ADDR", free_loopback_addr().to_string())
        .env_remove("OMNINODE_KYA_TRUSTED_PRINCIPALS")
        .env_remove("OMNINODE_KYA_TRUSTED_STATUS_ISSUERS")
        .env_remove("OMNINODE_ENV")
        .output()
        .expect("executar omninode sem política KYA");
    assert!(
        !denied.status.success(),
        "omninode deve falhar fechado sem OMNINODE_KYA_TRUSTED_PRINCIPALS e sem flag dev"
    );
    let stderr = String::from_utf8_lossy(&denied.stderr);
    assert!(
        stderr.contains("FAIL_CLOSED") && stderr.contains("OMNINODE_KYA_TRUSTED_PRINCIPALS"),
        "stderr deveria indicar bloqueio fail-closed por ausência de OMNINODE_KYA_TRUSTED_PRINCIPALS, obtido: {stderr}"
    );

    // 2. Com --allow-insecure-no-kya-handshake e OMNINODE_ENV=production deve falhar fechado.
    let dir_prod = unique_temp_dir("cli-prod-optout-denied");
    let denied_prod = Command::new(bin)
        .args([
            "--allow-volatile-state",
            "--allow-insecure-no-kya-handshake",
        ])
        .env("OMNINODE_ENV", "production")
        .env("OMNINODE_PORT", "0")
        .env(
            "OMNINODE_IDENTITY_KEY_PATH",
            dir_prod.join("omninode-identity.key"),
        )
        .env("OMNINODE_HEALTH_ADDR", free_loopback_addr().to_string())
        .output()
        .expect("executar omninode com opt-out em produção");
    assert!(
        !denied_prod.status.success(),
        "omninode deve proibir --allow-insecure-no-kya-handshake quando OMNINODE_ENV=production"
    );
    let prod_stderr = String::from_utf8_lossy(&denied_prod.stderr);
    assert!(
        prod_stderr.contains("FAIL_CLOSED")
            && prod_stderr.contains("--allow-insecure-no-kya-handshake")
            && prod_stderr.contains("OMNINODE_ENV=production"),
        "stderr deveria proibir flag em OMNINODE_ENV=production, obtido: {prod_stderr}"
    );

    // 3. Fora de produção com --allow-insecure-no-kya-handshake inicia e audita em /healthz.
    let dir_dev = unique_temp_dir("cli-dev-optout-audited");
    let health_addr = free_loopback_addr();
    let mut child = Command::new(bin)
        .args([
            "--allow-volatile-state",
            "--allow-insecure-no-kya-handshake",
        ])
        .env("OMNINODE_ENV", "development")
        .env("OMNINODE_PORT", "0")
        .env(
            "OMNINODE_IDENTITY_KEY_PATH",
            dir_dev.join("omninode-identity.key"),
        )
        .env("OMNINODE_HEALTH_ADDR", health_addr.to_string())
        .env_remove("OMNINODE_KYA_TRUSTED_PRINCIPALS")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("iniciar omninode com opt-out dev auditável");

    wait_for_readyz(health_addr, std::time::Duration::from_secs(10)).await;
    let (status, body) = http_get_json(health_addr, "/healthz")
        .await
        .expect("consultar /healthz em opt-out dev");
    assert_eq!(status, 200);
    assert_eq!(body["alive"], true);
    assert_eq!(
        body["kya_handshake_required"], false,
        "/healthz deve auditar kya_handshake_required=false quando --allow-insecure-no-kya-handshake está ativo, obtido: {body}"
    );
    terminate_child(&mut child);
}

#[tokio::test]
async fn production_bootstrap_rejects_unauthenticated_rpc_fail_closed() {
    use arkhe_consensus_core::ValidatorRegistry;
    use arkhe_omninode_client::CidV1;
    use arkhe_openclaw::reputation::{AgentReputationTracker, ReputationStateSnapshot};
    use arkhe_p2p::{
        p4_storage::{XCHACHA20_KEY_BYTES, XCHACHA20_NONCE_BYTES},
        EncryptedChunkCodec, XChaCha20Poly1305ChunkCodec,
    };
    use arkhe_p2p_guard::{ed25519_pubkey_from_keypair, StakeAdmissionConfig};
    use omninode_service::admission::AdmissionSnapshotFile;
    use omninode_service::libp2p_transport::load_or_create_persistent_keypair;
    use std::collections::HashSet;
    use std::process::{Command, Stdio};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    let principal = Ed25519Actor::from_seed([51u8; 32]);
    let status_issuer = Ed25519Actor::from_seed([52u8; 32]);
    let peer = Ed25519Actor::from_seed([53u8; 32]);
    let unauth_peer = Ed25519Actor::from_seed([54u8; 32]);

    // Prepara chunk cifrado P4 válido para testar PutEncryptedChunk / GetEncryptedChunk.
    let codec = XChaCha20Poly1305ChunkCodec;
    let key = [0x5Au8; XCHACHA20_KEY_BYTES];
    let nonce = [0xA5u8; XCHACHA20_NONCE_BYTES];
    let plaintext = b"chunk-cifrado-validado-por-handshake-kya-p0";
    let (mut envelope, ciphertext) = codec
        .seal_chunk_with_nonce(&key, &nonce, plaintext)
        .expect("cifrar chunk P4");
    let cid = CidV1::from_bytes(&ciphertext).to_string();
    envelope.cid = cid.clone();

    // Parte 1: OmniNodeServer padrão sem verificador acoplado falha fechado com VerifierNotConfigured
    // e bloqueia ChainStatus, PutEncryptedChunk e GetEncryptedChunk (sem retorno Ok(()) fail-open).
    let unconfigured_server = OmniNodeServer::new(
        ChunkStorage::new(),
        "/ip4/127.0.0.1/tcp/0".parse().expect("loopback multiaddr"),
        Keypair::generate_ed25519(),
        Arc::new(PeerAllowlist::new([peer.peer_id])),
    );
    assert!(
        unconfigured_server.require_kya_handshake(),
        "OmniNodeServer deve exigir handshake KYA por padrão"
    );
    assert_eq!(
        unconfigured_server.check_peer_handshake_admission(&peer.peer_id),
        Err(PeerHandshakeError::VerifierNotConfigured),
        "sem verificador configurado, check_peer_handshake_admission deve retornar VerifierNotConfigured (nunca Ok(()))"
    );
    let (unconf_shutdown_tx, unconf_shutdown_rx) = oneshot::channel();
    let (unconf_bound_tx, unconf_bound_rx) = oneshot::channel();
    let unconf_task = tokio::spawn(async move {
        unconfigured_server
            .serve_until_with_addr(unconf_shutdown_rx, unconf_bound_tx)
            .await
    });
    let (unconf_peer_id, unconf_addr) = unconf_bound_rx.await.expect("servidor padrão bound");

    assert!(
        send_request(
            &peer.libp2p_keypair,
            unconf_peer_id,
            unconf_addr.clone(),
            &OmniNodeRequest::ChainStatus,
        )
        .await
        .is_err(),
        "ChainStatus sem verificador KYA deve falhar fechado"
    );
    assert!(
        send_request(
            &peer.libp2p_keypair,
            unconf_peer_id,
            unconf_addr.clone(),
            &OmniNodeRequest::PutEncryptedChunk {
                cid: cid.clone(),
                envelope: envelope.clone(),
                ciphertext: ciphertext.clone(),
            },
        )
        .await
        .is_err(),
        "PutEncryptedChunk sem verificador KYA deve falhar fechado"
    );
    assert!(
        send_request(
            &peer.libp2p_keypair,
            unconf_peer_id,
            unconf_addr,
            &OmniNodeRequest::GetEncryptedChunk { cid: cid.clone() },
        )
        .await
        .is_err(),
        "GetEncryptedChunk sem verificador KYA deve falhar fechado"
    );
    let _ = unconf_shutdown_tx.send(());
    unconf_task.await.expect("join").expect("clean shutdown");

    // Parte 2: Bootstrap real do binário `omninode-service` em produção com
    // OMNINODE_KYA_TRUSTED_PRINCIPALS e OMNINODE_KYA_TRUSTED_STATUS_ISSUERS.
    let dir = unique_temp_dir("prod-bootstrap-e2e");
    let db_path = dir.join("omninode_chunks.db");
    let identity_path = dir.join("omninode-identity.key");
    let snapshot_path = dir.join("admission_snapshot.cbor");
    let bin = env!("CARGO_BIN_EXE_omninode-service");

    let server_identity =
        load_or_create_persistent_keypair(&identity_path).expect("identidade persistente");
    let server_peer_id = server_identity.public().to_peer_id();

    let peer_pk = ed25519_pubkey_from_keypair(&peer.libp2p_keypair).expect("pubkey peer");
    let unauth_peer_pk =
        ed25519_pubkey_from_keypair(&unauth_peer.libp2p_keypair).expect("pubkey unauth_peer");
    let mut tracker = AgentReputationTracker::with_policy(100_000, 1);
    tracker
        .enroll_validator(peer_pk, 250_000, 1)
        .expect("inscrever peer")
        .record_successes(10);
    tracker
        .enroll_validator(unauth_peer_pk, 250_000, 1)
        .expect("inscrever unauth_peer")
        .record_successes(10);
    let mut registry = ValidatorRegistry::new();
    registry
        .onboard_bonded("val-kya-peer", peer_pk, 250_000)
        .expect("registrar peer");
    registry
        .onboard_bonded("val-kya-unauth-peer", unauth_peer_pk, 250_000)
        .expect("registrar unauth_peer");
    let rep_snap =
        ReputationStateSnapshot::from_tracker(&tracker, &HashSet::new()).expect("snapshot");
    let pinned_root = rep_snap.reputation_state_root();
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("relógio válido")
        .as_secs();

    let snap_file = AdmissionSnapshotFile {
        reputation_snapshot: rep_snap,
        validator_registry: Some(registry),
        captured_at_unix_secs: now_unix,
        expected_reputation_state_root: Some(pinned_root),
        config: Some(StakeAdmissionConfig {
            min_bonded_stake: 200_000,
            min_reputation_bps: 5_000,
            max_snapshot_age_secs: 300,
            max_snapshot_future_skew_secs: 30,
            current_epoch: 5,
        }),
    };
    std::fs::write(
        &snapshot_path,
        snap_file
            .to_canonical_cbor()
            .expect("serializar snapshot CBOR"),
    )
    .expect("gravar snapshot");

    let bind_addr = free_loopback_addr();
    let health_addr = free_loopback_addr();
    let remote_addr: Multiaddr = format!("/ip4/127.0.0.1/tcp/{}", bind_addr.port())
        .parse()
        .expect("multiaddr válido");

    let mut child = Command::new(bin)
        .env("OMNINODE_ENV", "production")
        .env("OMNINODE_STORAGE_PATH", &db_path)
        .env("OMNINODE_IDENTITY_KEY_PATH", &identity_path)
        .env("OMNINODE_BIND_ADDR", bind_addr.to_string())
        .env("OMNINODE_HEALTH_ADDR", health_addr.to_string())
        .env("OMNINODE_ADMISSION_SNAPSHOT_PATH", &snapshot_path)
        .env("OMNINODE_EXPECTED_REPUTATION_ROOT", pinned_root.to_hex())
        .env("OMNINODE_KYA_TRUSTED_PRINCIPALS", &principal.did)
        .env("OMNINODE_KYA_TRUSTED_STATUS_ISSUERS", &status_issuer.did)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("iniciar binário omninode-service em modo produção KYA fail-closed");

    wait_for_readyz(health_addr, Duration::from_secs(10)).await;

    let (health_status, health_body) = http_get_json(health_addr, "/healthz")
        .await
        .expect("consultar /healthz em modo produção");
    assert_eq!(health_status, 200);
    assert_eq!(
        health_body["kya_handshake_required"], true,
        "/healthz de produção deve reportar kya_handshake_required=true, obtido: {health_body}"
    );

    // Negativo: sem PeerHandshake, RPC / PutEncryptedChunk / GetEncryptedChunk devem ser bloqueados.
    assert!(
        send_request(
            &unauth_peer.libp2p_keypair,
            server_peer_id,
            remote_addr.clone(),
            &OmniNodeRequest::ChainStatus,
        )
        .await
        .is_err(),
        "ChainStatus sem PeerHandshake deve ser bloqueado no binário omninode"
    );
    assert!(
        send_request(
            &unauth_peer.libp2p_keypair,
            server_peer_id,
            remote_addr.clone(),
            &OmniNodeRequest::PutEncryptedChunk {
                cid: cid.clone(),
                envelope: envelope.clone(),
                ciphertext: ciphertext.clone(),
            },
        )
        .await
        .is_err(),
        "PutEncryptedChunk sem PeerHandshake deve ser bloqueado no binário omninode"
    );
    assert!(
        send_request(
            &unauth_peer.libp2p_keypair,
            server_peer_id,
            remote_addr.clone(),
            &OmniNodeRequest::GetEncryptedChunk { cid: cid.clone() },
        )
        .await
        .is_err(),
        "GetEncryptedChunk sem PeerHandshake deve ser bloqueado no binário omninode"
    );
    assert!(
        send_request(
            &peer.libp2p_keypair,
            server_peer_id,
            remote_addr.clone(),
            &OmniNodeRequest::ChainStatus,
        )
        .await
        .is_err(),
        "peer também deve ser bloqueado antes de completar PeerHandshake"
    );

    // Positivo: após PeerHandshake válido (DID + Mandate monotônico + BSL v1.0 fresco emitido por
    // OMNINODE_KYA_TRUSTED_STATUS_ISSUERS), o peer é admitido para RPC e chunks cifrados P4.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("relógio válido")
        .as_secs();
    let mandate = build_mandate(
        &principal.did,
        &peer.did,
        &[TEST_ACTION, "omninode:chunk"],
        now.saturating_sub(30),
        now + 300,
    );
    let principal_signature =
        principal.sign_hex(&mandate_payload(&mandate).expect("mandate payload"));
    let digest = mandate_digest(&mandate).expect("mandate digest");
    let hs_bytes = handshake_payload(
        &peer.peer_id,
        &peer.did,
        &mandate.principal_did,
        &digest,
        TEST_CHALLENGE,
        now,
    )
    .expect("handshake payload");
    let handshake_signature = peer.sign_hex(&hs_bytes);
    let bsl_env = build_status_envelope(
        &status_issuer,
        &mandate,
        BslSnapshotSpec {
            purpose: StatusPurpose::Revocation,
            list_id: "https://status.arkhe.test/prod-revocation/v1",
            index: 17,
            sequence: 1,
            valid_from: now.saturating_sub(15),
            valid_until: now + 240,
            bit_set: false,
        },
    );
    let creds = PeerHandshakeCredentials {
        agent_did: peer.did.clone(),
        challenge: TEST_CHALLENGE.to_string(),
        issued_at: now,
        handshake_signature,
        mandate,
        principal_signature,
        delegation_chain: Vec::new(),
        revocation_evidence: RevocationEvidence::BitstringStatusList(Box::new(bsl_env)),
        suspension_status: None,
    };

    let hs_resp = send_request(
        &peer.libp2p_keypair,
        server_peer_id,
        remote_addr.clone(),
        &OmniNodeRequest::PeerHandshake {
            credentials: Box::new(creds),
        },
    )
    .await
    .expect("enviar PeerHandshake válido ao binário omninode");
    assert!(
        matches!(hs_resp, OmniNodeResponse::HandshakeAdmitted { .. }),
        "PeerHandshake válido deve ser admitido, obtido: {hs_resp:?}"
    );

    let status_resp = send_request(
        &peer.libp2p_keypair,
        server_peer_id,
        remote_addr.clone(),
        &OmniNodeRequest::ChainStatus,
    )
    .await
    .expect("ChainStatus após PeerHandshake válido");
    assert!(matches!(
        status_resp,
        OmniNodeResponse::ChainStatus { chain_len: 0, .. }
    ));

    let put_resp = send_request(
        &peer.libp2p_keypair,
        server_peer_id,
        remote_addr.clone(),
        &OmniNodeRequest::PutEncryptedChunk {
            cid: cid.clone(),
            envelope: envelope.clone(),
            ciphertext: ciphertext.clone(),
        },
    )
    .await
    .expect("PutEncryptedChunk após PeerHandshake válido");
    assert!(
        matches!(put_resp, OmniNodeResponse::EncryptedChunkStored { .. }),
        "PutEncryptedChunk autenticado deve persistir chunk P4, obtido: {put_resp:?}"
    );

    let get_resp = send_request(
        &peer.libp2p_keypair,
        server_peer_id,
        remote_addr,
        &OmniNodeRequest::GetEncryptedChunk { cid: cid.clone() },
    )
    .await
    .expect("GetEncryptedChunk após PeerHandshake válido");
    match get_resp {
        OmniNodeResponse::EncryptedChunk {
            cid: got_cid,
            ciphertext: got_ct,
            ..
        } => {
            assert_eq!(got_cid, cid);
            assert_eq!(got_ct, ciphertext);
        }
        other => panic!("esperado EncryptedChunk após handshake válido, obtido: {other:?}"),
    }

    terminate_child(&mut child);
}

#[tokio::test]
async fn strict_flag_enforces_kya_verifier_in_omninode_bootstrap() {
    use arkhe_consensus_core::ValidatorRegistry;
    use arkhe_openclaw::reputation::{AgentReputationTracker, ReputationStateSnapshot};
    use arkhe_p2p_guard::{ed25519_pubkey_from_keypair, StakeAdmissionConfig};
    use omninode_service::admission::AdmissionSnapshotFile;
    use omninode_service::kya_handshake::{
        ENV_ARKHE_ENV, ENV_KYA_EXPECTED_AUDIENCE, ENV_KYA_MIN_STATUS_SEQUENCE,
        ENV_KYA_REQUIRED_ACTION, ENV_KYA_TRUSTED_PRINCIPALS, ENV_KYA_TRUSTED_STATUS_ISSUERS,
        ENV_REQUIRE_KYA_HANDSHAKE,
    };
    use omninode_service::libp2p_transport::load_or_create_persistent_keypair;
    use std::collections::HashSet;
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn http_get_status(addr: SocketAddr, path: &str) -> std::io::Result<u16> {
        let mut stream = TcpStream::connect(addr).await?;
        let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await?;
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await?;
        let head = raw.split("\r\n\r\n").next().unwrap_or("");
        head.lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "status HTTP ausente")
            })
    }

    let bin = env!("CARGO_BIN_EXE_omninode-service");
    let dir = unique_temp_dir("kya-bootstrap-strict");
    let db_path = dir.join("omninode_chunks.db");
    let identity_path = dir.join("omninode-identity.key");
    let snapshot_path = dir.join("admission_snapshot.cbor");

    // 1. Flag CLI --require-kya-handshake sem variáveis de política deve falhar o boot (fail-closed).
    let cli_missing_output = Command::new(bin)
        .arg("--require-kya-handshake")
        .arg("--allow-volatile-state")
        .env_remove(ENV_REQUIRE_KYA_HANDSHAKE)
        .env_remove(ENV_ARKHE_ENV)
        .env_remove("OMNINODE_ENV")
        .env_remove(ENV_KYA_TRUSTED_PRINCIPALS)
        .env_remove(ENV_KYA_EXPECTED_AUDIENCE)
        .env_remove(ENV_KYA_REQUIRED_ACTION)
        .output()
        .expect("executar omninode-service com --require-kya-handshake sem política");
    assert_eq!(
        cli_missing_output.status.code(),
        Some(1),
        "--require-kya-handshake sem política deve abortar com código 1"
    );
    let cli_stderr = String::from_utf8_lossy(&cli_missing_output.stderr);
    assert!(
        cli_stderr.contains(ENV_KYA_TRUSTED_PRINCIPALS),
        "stderr deve indicar variável de política KYA ausente, obtido: {cli_stderr}"
    );

    // 2. Env OMNINODE_REQUIRE_KYA_HANDSHAKE=true sem variáveis de política deve falhar o boot.
    let env_missing_output = Command::new(bin)
        .arg("--allow-volatile-state")
        .env(ENV_REQUIRE_KYA_HANDSHAKE, "true")
        .env_remove(ENV_ARKHE_ENV)
        .env_remove("OMNINODE_ENV")
        .env_remove(ENV_KYA_TRUSTED_PRINCIPALS)
        .output()
        .expect("executar omninode-service com OMNINODE_REQUIRE_KYA_HANDSHAKE=true sem política");
    assert_eq!(
        env_missing_output.status.code(),
        Some(1),
        "OMNINODE_REQUIRE_KYA_HANDSHAKE=true sem política deve abortar com código 1"
    );

    // 3. Perfis staging/production ativam KYA fail-closed mesmo sem flag explícita, e rejeitam opt-out.
    for profile in ["staging", "production"] {
        let profile_missing = Command::new(bin)
            .arg("--allow-volatile-state")
            .env(ENV_ARKHE_ENV, profile)
            .env_remove(ENV_REQUIRE_KYA_HANDSHAKE)
            .env_remove("OMNINODE_ENV")
            .env_remove(ENV_KYA_TRUSTED_PRINCIPALS)
            .output()
            .expect("executar omninode-service em perfil estrito sem política");
        assert_eq!(
            profile_missing.status.code(),
            Some(1),
            "perfil ARKHE_ENV={profile} sem política KYA deve abortar com código 1"
        );

        let profile_conflict = Command::new(bin)
            .arg("--allow-volatile-state")
            .env(ENV_ARKHE_ENV, profile)
            .env(ENV_REQUIRE_KYA_HANDSHAKE, "false")
            .env_remove("OMNINODE_ENV")
            .output()
            .expect("executar omninode-service tentando desabilitar KYA em perfil estrito");
        assert_eq!(
            profile_conflict.status.code(),
            Some(1),
            "OMNINODE_REQUIRE_KYA_HANDSHAKE=false em ARKHE_ENV={profile} deve abortar com código 1"
        );
    }

    // 4. Boot E2E real com --require-kya-handshake + política KYA válida + snapshot anti-Sybil:
    //    prova que KyaStatusAdmissionVerifier foi instanciado e acoplado em main.rs.
    let principal = Ed25519Actor::from_seed([51u8; 32]);
    let peer = Ed25519Actor::from_seed([52u8; 32]);

    let server_identity =
        load_or_create_persistent_keypair(&identity_path).expect("criar identidade do servidor");
    let server_peer_id = server_identity.public().to_peer_id();
    let peer_pk = ed25519_pubkey_from_keypair(&peer.libp2p_keypair)
        .expect("extrair chave pública Ed25519 do peer");

    let mut tracker = AgentReputationTracker::with_policy(100_000, 1);
    tracker
        .enroll_validator(peer_pk, 250_000, 1)
        .expect("inscrever peer no tracker de reputação")
        .record_successes(10);
    let mut registry = ValidatorRegistry::new();
    registry
        .onboard_bonded("val-kya-peer", peer_pk, 250_000)
        .expect("registrar peer no ValidatorRegistry");
    let rep_snap = ReputationStateSnapshot::from_tracker(&tracker, &HashSet::new())
        .expect("gerar snapshot de reputação");
    let pinned_root = rep_snap.reputation_state_root();
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("relógio do sistema")
        .as_secs();
    let snap_file = AdmissionSnapshotFile {
        reputation_snapshot: rep_snap,
        validator_registry: Some(registry),
        captured_at_unix_secs: now_unix,
        expected_reputation_state_root: Some(pinned_root),
        config: Some(StakeAdmissionConfig {
            min_bonded_stake: 200_000,
            min_reputation_bps: 5_000,
            max_snapshot_age_secs: 300,
            max_snapshot_future_skew_secs: 30,
            current_epoch: 5,
        }),
    };
    std::fs::write(
        &snapshot_path,
        snap_file
            .to_canonical_cbor()
            .expect("codificar snapshot CBOR"),
    )
    .expect("gravar snapshot anti-Sybil");

    let bind_addr = free_loopback_addr();
    let health_addr = free_loopback_addr();
    let remote_addr: Multiaddr = format!("/ip4/127.0.0.1/tcp/{}", bind_addr.port())
        .parse()
        .expect("multiaddr válido");

    let mut child = Command::new(bin)
        .arg("--require-kya-handshake")
        .env("OMNINODE_STORAGE_PATH", &db_path)
        .env("OMNINODE_IDENTITY_KEY_PATH", &identity_path)
        .env("OMNINODE_BIND_ADDR", bind_addr.to_string())
        .env("OMNINODE_HEALTH_ADDR", health_addr.to_string())
        .env("OMNINODE_ADMISSION_SNAPSHOT_PATH", &snapshot_path)
        .env("OMNINODE_EXPECTED_REPUTATION_ROOT", pinned_root.to_hex())
        .env("OMNINODE_REQUIRE_ADMISSION_SNAPSHOT", "true")
        .env(ENV_ARKHE_ENV, "production")
        .env(ENV_REQUIRE_KYA_HANDSHAKE, "true")
        .env(ENV_KYA_TRUSTED_PRINCIPALS, &principal.did)
        .env(ENV_KYA_TRUSTED_STATUS_ISSUERS, &principal.did)
        .env(ENV_KYA_EXPECTED_AUDIENCE, TEST_AUDIENCE)
        .env(ENV_KYA_REQUIRED_ACTION, TEST_ACTION)
        .env(ENV_KYA_MIN_STATUS_SEQUENCE, "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("iniciar omninode-service com --require-kya-handshake");

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut ready = false;
    while Instant::now() < deadline {
        if let Ok(200) = http_get_status(health_addr, "/readyz").await {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        ready,
        "omninode-service com política KYA válida não ficou pronto em /readyz"
    );

    // 4a. Antes do PeerHandshake KYA, RPC deve ser rejeitada mesmo com snapshot anti-Sybil válido.
    let unauthenticated_rpc = send_request(
        &peer.libp2p_keypair,
        server_peer_id,
        remote_addr.clone(),
        &OmniNodeRequest::ChainStatus,
    )
    .await;
    assert!(
        unauthenticated_rpc.is_err(),
        "RPC sem PeerHandshake KYA deve ser rejeitada quando --require-kya-handshake está ativo"
    );

    // 4b. PeerHandshake com credenciais DID/Mandate/BSL válidas deve ser admitido.
    let live_now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("relógio do sistema")
        .as_secs();
    let valid_creds = build_valid_credentials(
        &principal,
        &peer,
        live_now.saturating_sub(2),
        1,
        live_now.saturating_sub(10),
        live_now + 240,
        false,
    );
    let hs_resp = send_request(
        &peer.libp2p_keypair,
        server_peer_id,
        remote_addr.clone(),
        &OmniNodeRequest::PeerHandshake {
            credentials: Box::new(valid_creds),
        },
    )
    .await
    .expect("PeerHandshake KYA válido sobre libp2p");
    assert!(
        matches!(hs_resp, OmniNodeResponse::HandshakeAdmitted { .. }),
        "esperado HandshakeAdmitted após credenciais KYA válidas, obtido: {hs_resp:?}"
    );

    // 4c. Após admissão KYA, RPC ChainStatus deve ser autorizada.
    let status_resp = send_request(
        &peer.libp2p_keypair,
        server_peer_id,
        remote_addr,
        &OmniNodeRequest::ChainStatus,
    )
    .await
    .expect("ChainStatus após PeerHandshake KYA válido");
    assert!(matches!(
        status_resp,
        OmniNodeResponse::ChainStatus { chain_len: 0, .. }
    ));

    #[cfg(unix)]
    {
        let pid = child.id().to_string();
        let kill_status = Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .expect("enviar SIGTERM ao omninode-service");
        assert!(kill_status.success());
        let wait_deadline = Instant::now() + Duration::from_secs(10);
        let exit_status = loop {
            if let Some(status) = child.try_wait().expect("aguardar saída do omninode") {
                break status;
            }
            assert!(
                Instant::now() < wait_deadline,
                "omninode-service não encerrou após SIGTERM"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert_eq!(exit_status.code(), Some(0));
    }

    #[cfg(not(unix))]
    {
        let _ = child.kill();
        let _ = child.wait();
    }

    // 5. Manifestos operacionais em ops/ devem ativar --require-kya-handshake e OMNINODE_REQUIRE_KYA_HANDSHAKE.
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../ops/domain-b/omninode-privacy-overlay");
    let deployment = std::fs::read_to_string(manifest_dir.join("k8s/deployment.yaml"))
        .expect("ler ops/domain-b/omninode-privacy-overlay/k8s/deployment.yaml");
    assert!(deployment.contains("--require-kya-handshake"));
    assert!(deployment.contains("OMNINODE_REQUIRE_KYA_HANDSHAKE"));
    assert!(deployment.contains("OMNINODE_KYA_TRUSTED_PRINCIPALS"));
    assert!(deployment.contains("OMNINODE_KYA_EXPECTED_AUDIENCE"));
    assert!(deployment.contains("OMNINODE_KYA_REQUIRED_ACTION"));

    let systemd_unit = std::fs::read_to_string(manifest_dir.join("systemd/arkhe-omninode.service"))
        .expect("ler ops/domain-b/omninode-privacy-overlay/systemd/arkhe-omninode.service");
    assert!(systemd_unit.contains("OMNINODE_REQUIRE_KYA_HANDSHAKE=true"));
    assert!(systemd_unit.contains("--require-kya-handshake"));

    let _ = std::fs::remove_dir_all(&dir);
}

/// Teste consumidor obrigatório (P0 fonte única de verdade):
/// Exercita `KyaHandshakeEnvConfig::from_lookup` — o mesmo parser de ambiente e CLI invocado por
/// `main.rs` no bootstrap do `omninode` — nos perfis `dev`, `staging` e `production`.
#[test]
fn kya_handshake_env_config_matches_main_bootstrap_across_profiles() {
    use omninode_service::kya_handshake::{
        KyaHandshakeEnvConfig, KyaHandshakeEnvError, DEFAULT_KYA_EXPECTED_AUDIENCE,
        DEFAULT_KYA_REQUIRED_ACTION, ENV_ARKHE_ENV, ENV_KYA_TRUSTED_PRINCIPALS,
        ENV_KYA_TRUSTED_STATUS_ISSUERS, ENV_OMNINODE_ENV, ENV_REQUIRE_KYA_HANDSHAKE,
    };
    use std::collections::HashMap;

    let principal = Ed25519Actor::from_seed([61u8; 32]);
    let issuer = Ed25519Actor::from_seed([62u8; 32]);

    let lookup_from = |vars: &[(&'static str, &str)]| {
        let map: HashMap<&'static str, String> =
            vars.iter().map(|(k, v)| (*k, (*v).to_string())).collect();
        move |key: &'static str| Ok(map.get(key).cloned())
    };

    // 1. Perfil `dev`: modo padrão é fail-closed; opt-out só funciona com --allow-insecure-no-kya-handshake.
    let dev_default_err =
        KyaHandshakeEnvConfig::from_lookup(false, false, lookup_from(&[(ENV_OMNINODE_ENV, "dev")]))
            .expect_err("perfil dev sem política e sem opt-out deve falhar fechado");
    assert_eq!(
        dev_default_err,
        KyaHandshakeEnvError::MissingPolicyVar {
            var: ENV_KYA_TRUSTED_PRINCIPALS
        }
    );

    let dev_opt_out =
        KyaHandshakeEnvConfig::from_lookup(true, false, lookup_from(&[(ENV_OMNINODE_ENV, "dev")]))
            .expect(
                "perfil dev com --allow-insecure-no-kya-handshake deve permitir opt-out auditável",
            );
    assert!(!dev_opt_out.is_enabled());
    assert!(dev_opt_out.enforced_by_profile().is_none());
    assert!(dev_opt_out.build_verifier().is_none());

    let dev_conflict = KyaHandshakeEnvConfig::from_lookup(
        true,
        true,
        lookup_from(&[(ENV_OMNINODE_ENV, "dev")]),
    )
    .expect_err("combinar --allow-insecure-no-kya-handshake com --require-kya-handshake deve falhar fechado");
    assert!(matches!(
        dev_conflict,
        KyaHandshakeEnvError::StrictModeConflict { .. }
    ));

    let dev_env_false = KyaHandshakeEnvConfig::from_lookup(
        false,
        false,
        lookup_from(&[
            (ENV_OMNINODE_ENV, "dev"),
            (ENV_REQUIRE_KYA_HANDSHAKE, "false"),
        ]),
    )
    .expect_err("OMNINODE_REQUIRE_KYA_HANDSHAKE=false sem flag CLI deve falhar fechado");
    assert!(matches!(
        dev_env_false,
        KyaHandshakeEnvError::StrictModeConflict { .. }
    ));

    // 2. Perfis `staging` e `production` (OMNINODE_ENV e ARKHE_ENV):
    //    proíbem --allow-insecure-no-kya-handshake e exigem política KYA válida.
    for (env_var, raw_profile, expected_tag) in [
        (ENV_OMNINODE_ENV, "staging", "OMNINODE_ENV=staging"),
        (ENV_OMNINODE_ENV, "production", "OMNINODE_ENV=production"),
        (ENV_ARKHE_ENV, "staging", "ARKHE_ENV=staging"),
        (ENV_ARKHE_ENV, "production", "ARKHE_ENV=production"),
    ] {
        let opt_out_err =
            KyaHandshakeEnvConfig::from_lookup(true, false, lookup_from(&[(env_var, raw_profile)]))
                .expect_err("opt-out inseguro deve ser proibido em staging/production");
        assert!(
            matches!(
                opt_out_err,
                KyaHandshakeEnvError::StrictModeConflict { ref source_reason }
                    if source_reason.contains(expected_tag)
            ),
            "esperado StrictModeConflict mencionando {expected_tag}, obtido: {opt_out_err:?}"
        );

        let missing_err = KyaHandshakeEnvConfig::from_lookup(
            false,
            false,
            lookup_from(&[(env_var, raw_profile)]),
        )
        .expect_err("staging/production sem OMNINODE_KYA_TRUSTED_PRINCIPALS deve falhar fechado");
        assert_eq!(
            missing_err,
            KyaHandshakeEnvError::MissingPolicyVar {
                var: ENV_KYA_TRUSTED_PRINCIPALS
            }
        );

        let valid_cfg = KyaHandshakeEnvConfig::from_lookup(
            false,
            false,
            lookup_from(&[
                (env_var, raw_profile),
                (ENV_KYA_TRUSTED_PRINCIPALS, &principal.did),
                (ENV_KYA_TRUSTED_STATUS_ISSUERS, &issuer.did),
            ]),
        )
        .expect("staging/production com política KYA válida deve construir verificador");
        assert!(valid_cfg.is_enabled());
        assert_eq!(valid_cfg.enforced_by_profile(), Some(expected_tag));
        let verifier = valid_cfg
            .build_verifier()
            .expect("verificador KYA deve ser instanciado");
        assert_eq!(
            verifier.policy().trusted_principals,
            vec![principal.did.clone()]
        );
        assert_eq!(
            verifier.policy().trusted_status_issuers,
            vec![issuer.did.clone()]
        );
        assert_eq!(
            verifier.policy().expected_audience,
            DEFAULT_KYA_EXPECTED_AUDIENCE
        );
        assert_eq!(
            verifier.policy().required_action,
            DEFAULT_KYA_REQUIRED_ACTION
        );
    }
}

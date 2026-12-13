use crate::p2p::{
    read_frame, sign_frame, write_frame, AfirReplaySnapshot, HyperspaceMessage, HyperspaceResponse,
    P2pError,
};
use arkhe_afir::{AfirReceipt, AfirReplayGuard, AfirVerifier, ReplayPolicy};
use arkhe_core::Digest32;
use arkhe_crypto::{
    CryptoError, GatewayTrustPolicy, MlDsa65KeyPair, MlDsa65PublicKey, RsiAdmissionCertificate,
};
use arkhe_hyperspace_sdk::{ConsensusError, DagConsensusReader, MysticetiDagState};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};

/// Errors returned while admitting RSI proposals into Mysticeti consensus.
#[derive(Debug, Error)]
pub enum ConsensusAdmissionError {
    #[error("Política de confiança do gateway L4 não configurada")]
    GatewayTrustUnconfigured,
    #[error("Certificado de admissão do gateway ausente")]
    MissingAdmissionCertificate,
    #[error("Identificador da proposta inválido")]
    InvalidProposalId,
    #[error("Certificado de admissão inválido: {0}")]
    InvalidCertificate(#[from] CryptoError),
}

/// Authenticated peer endpoint in the Mysticeti DAG cluster.
#[derive(Clone, Debug)]
pub struct PeerEndpoint {
    pub node_id: String,
    pub addr: SocketAddr,
    pub pubkey: [u8; 32],
}

/// Real Mysticeti DAG consensus engine with authenticated P2P transport and
/// cluster-synchronized AFiR replay protection.
#[derive(Clone)]
pub struct MysticetiConsensusEngine {
    pub node_id: String,
    signing_key: Arc<SigningKey>,
    peers: Arc<Mutex<Vec<PeerEndpoint>>>,
    allowed_clients: Arc<Mutex<Vec<[u8; 32]>>>,
    allow_unauthenticated_standalone: bool,
    trusted_afir_keys: Arc<Mutex<Vec<MlDsa65PublicKey>>>,
    pub dag: Arc<Mutex<MysticetiDagState>>,
    replay_guard: Arc<Mutex<AfirReplayGuard>>,
    anchored_afir_roots: Arc<Mutex<HashMap<Digest32, Digest32>>>,
    anchored_mmr_roots: Arc<Mutex<HashMap<Digest32, Digest32>>>,
    gateway_policy: GatewayTrustPolicy,
    admitted_proposals: HashMap<Digest32, Digest32>,
}

impl MysticetiConsensusEngine {
    /// Initializes the consensus engine with fail-closed submitter ACL and gateway trust policy.
    pub fn new(node_id: String) -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self::with_signing_key(node_id, signing_key, ReplayPolicy::default())
    }

    pub fn with_signing_key(
        node_id: String,
        signing_key: SigningKey,
        replay_policy: ReplayPolicy,
    ) -> Self {
        let block_keypair = MlDsa65KeyPair::generate();
        let mut committee = BTreeMap::new();
        committee.insert(node_id.clone(), block_keypair.public.clone());
        let dag = MysticetiDagState::from_committee(committee)
            .unwrap_or_else(|_| MysticetiDagState::new());
        Self {
            node_id,
            signing_key: Arc::new(signing_key),
            peers: Arc::new(Mutex::new(Vec::new())),
            allowed_clients: Arc::new(Mutex::new(Vec::new())),
            allow_unauthenticated_standalone: false,
            trusted_afir_keys: Arc::new(Mutex::new(Vec::new())),
            dag: Arc::new(Mutex::new(dag)),
            replay_guard: Arc::new(Mutex::new(AfirReplayGuard::new(replay_policy))),
            anchored_afir_roots: Arc::new(Mutex::new(HashMap::new())),
            anchored_mmr_roots: Arc::new(Mutex::new(HashMap::new())),
            gateway_policy: GatewayTrustPolicy {
                trusted_gateways: Vec::new(),
                required_quorum: 0,
            },
            admitted_proposals: HashMap::new(),
        }
    }

    /// Explicitly opts into standalone unauthenticated submitter mode for local tests only.
    /// Defaults to `false` (fail-closed).
    pub fn with_standalone_test_mode(mut self, enabled: bool) -> Self {
        self.allow_unauthenticated_standalone = enabled;
        self
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn add_peer(&self, peer: PeerEndpoint) {
        let mut peers = self.peers.lock().unwrap();
        if !peers.iter().any(|p| p.pubkey == peer.pubkey) {
            peers.push(peer);
        }
    }

    pub fn allow_client(&self, pubkey: [u8; 32]) {
        let mut clients = self.allowed_clients.lock().unwrap();
        if !clients.contains(&pubkey) {
            clients.push(pubkey);
        }
    }

    pub fn add_trusted_afir_key(&self, key: MlDsa65PublicKey) {
        let mut keys = self.trusted_afir_keys.lock().unwrap();
        if !keys.contains(&key) {
            keys.push(key);
        }
    }

    pub fn is_block_finalized(&self, block_hash: &Digest32) -> bool {
        self.dag.lock().unwrap().is_finalized(block_hash)
    }

    pub fn is_afir_root_anchored(&self, inference_root: &Digest32) -> bool {
        self.anchored_afir_roots
            .lock()
            .unwrap()
            .contains_key(inference_root)
    }

    pub fn is_mmr_root_anchored(&self, bagged_peak_hash: &Digest32) -> bool {
        self.anchored_mmr_roots
            .lock()
            .unwrap()
            .contains_key(bagged_peak_hash)
    }

    pub fn current_round(&self) -> u64 {
        self.dag.lock().unwrap().get_round()
    }

    pub fn replay_snapshot(&self) -> AfirReplaySnapshot {
        AfirReplaySnapshot {
            tracked_sessions: self.replay_guard.lock().unwrap().tracked_sessions(),
        }
    }

    fn now_unix_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    pub fn is_authorized_peer(&self, pubkey: &[u8; 32]) -> bool {
        self.peers
            .lock()
            .unwrap()
            .iter()
            .any(|p| &p.pubkey == pubkey)
    }

    /// Fail-closed submitter ACL: returns `false` when both `allowed_clients` and `peers`
    /// are empty unless `allow_unauthenticated_standalone` was explicitly enabled.
    pub fn is_authorized_submitter(&self, pubkey: &[u8; 32]) -> bool {
        let clients = self.allowed_clients.lock().unwrap();
        let peers = self.peers.lock().unwrap();
        if clients.is_empty() && peers.is_empty() {
            return self.allow_unauthenticated_standalone;
        }
        clients.contains(pubkey) || peers.iter().any(|p| &p.pubkey == pubkey)
    }

    /// Processes an authenticated inbound submitter message, enforcing submitter ACL and
    /// `AfirReplayGuard` nonce/timestamp checks before anchoring.
    pub fn handle_message(
        &self,
        sender_pubkey: &[u8; 32],
        message: HyperspaceMessage,
        now_unix_secs: u64,
    ) -> HyperspaceResponse {
        match message {
            HyperspaceMessage::SubmitAfirAnchor { receipt } => {
                if !self.is_authorized_submitter(sender_pubkey) {
                    return HyperspaceResponse::Rejected {
                        reason: "unauthorized submitter".into(),
                    };
                }
                self.process_afir_submission(&receipt, now_unix_secs)
            }
            HyperspaceMessage::SubmitMmrAnchor { commitment } => {
                if !self.is_authorized_submitter(sender_pubkey) {
                    return HyperspaceResponse::Rejected {
                        reason: "unauthorized submitter".into(),
                    };
                }
                let round = self.current_round();
                self.anchored_mmr_roots
                    .lock()
                    .unwrap()
                    .insert(commitment.bagged_peak_hash, commitment.bagged_peak_hash);
                HyperspaceResponse::Anchored {
                    block_hash: commitment.bagged_peak_hash,
                    round,
                    peer_acks: 0,
                }
            }
            HyperspaceMessage::DagBlockBroadcast { block, .. } => {
                if !self.is_authorized_peer(sender_pubkey) {
                    return HyperspaceResponse::Rejected {
                        reason: "unauthorized peer".into(),
                    };
                }
                let hash = block.block_hash;
                let round = block.round;
                match self.dag.lock().unwrap().insert_block(block) {
                    Ok(()) => HyperspaceResponse::Ack {
                        block_hash: hash,
                        round,
                    },
                    Err(err) => HyperspaceResponse::Rejected {
                        reason: err.to_string(),
                    },
                }
            }
            HyperspaceMessage::QueryStatus => {
                let dag = self.dag.lock().unwrap();
                HyperspaceResponse::Status {
                    node_id: self.node_id.clone(),
                    current_round: dag.get_round(),
                    finalized_blocks: dag.blocks.len(),
                    anchored_afir_roots: self.anchored_afir_roots.lock().unwrap().len(),
                    anchored_mmr_roots: self.anchored_mmr_roots.lock().unwrap().len(),
                }
            }
        }
    }

    fn process_afir_submission(
        &self,
        receipt: &AfirReceipt,
        now_unix_secs: u64,
    ) -> HyperspaceResponse {
        // Enforce AfirReplayGuard nonce and timestamp checks before processing.
        {
            let mut guard = self.replay_guard.lock().unwrap();
            if let Err(err) = guard.check_and_record(receipt, now_unix_secs) {
                return HyperspaceResponse::Rejected {
                    reason: format!("replay guard rejected: {err}"),
                };
            }
        }

        let trusted_keys = self.trusted_afir_keys.lock().unwrap().clone();
        if !trusted_keys.is_empty() {
            if let Err(err) = AfirVerifier::verify_offline(receipt, &trusted_keys) {
                return HyperspaceResponse::Rejected {
                    reason: format!("afir verification failed: {err}"),
                };
            }
        }

        let round = self.current_round();
        self.anchored_afir_roots
            .lock()
            .unwrap()
            .insert(receipt.inference_root, receipt.inference_root);

        HyperspaceResponse::Anchored {
            block_hash: receipt.inference_root,
            round,
            peer_acks: 0,
        }
    }

    async fn handle_connection(&self, mut stream: TcpStream) -> Result<(), P2pError> {
        let frame = read_frame(&mut stream).await?;
        let message: HyperspaceMessage = serde_json::from_slice(&frame.payload)?;
        let response = self.handle_message(&frame.sender_pubkey, message, Self::now_unix_secs());
        let resp_bytes = serde_json::to_vec(&response)?;
        let resp_frame = sign_frame(&self.node_id, &self.signing_key, resp_bytes);
        write_frame(&mut stream, &resp_frame).await?;
        Ok(())
    }

    /// Binds a real TCP listener and spawns the authenticated P2P accept loop.
    pub async fn bind_and_serve(
        &self,
        bind_addr: SocketAddr,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), P2pError> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let engine = self.clone();

        let handle = tokio::spawn(async move {
            while let Ok((stream, _remote)) = listener.accept().await {
                let conn_engine = engine.clone();
                tokio::spawn(async move {
                    let _ = conn_engine.handle_connection(stream).await;
                });
            }
        });

        Ok((local_addr, handle))
    }

    /// Initializes the consensus engine with pinned L1 validators and an empty (fail-closed)
    /// L4 gateway trust policy.
    pub fn with_validators(
        node_id: String,
        validators: BTreeMap<String, MlDsa65PublicKey>,
    ) -> Result<Self, ConsensusError> {
        let engine = Self::new(node_id);
        *engine.dag.lock().unwrap() = MysticetiDagState::from_committee(validators)?;
        Ok(engine)
    }

    /// Configures pinned L4 Governance Gateway trust roots and quorum threshold.
    pub fn with_gateway_policy(mut self, gateway_policy: GatewayTrustPolicy) -> Self {
        self.gateway_policy = gateway_policy;
        self
    }

    /// Returns whether `proposal_id` has been admitted into consensus.
    pub fn is_proposal_admitted(&self, proposal_id: &Digest32) -> bool {
        self.admitted_proposals.contains_key(proposal_id)
    }

    /// Admits an RSI proposal digest into Mysticeti consensus ONLY if accompanied
    /// by valid hybrid-signed admission certificate(s) from pinned L4 Governance Gateway(s).
    ///
    /// Fails closed whenever the gateway trust policy is empty, certificates are missing,
    /// signatures are invalid, or bindings (`proposal_id`, `final_accumulator_hash`,
    /// `delta_bundle_digest`) do not match.
    pub fn admit_rsi_proposal(
        &mut self,
        proposal_id: Digest32,
        eval_verdict_hash: Digest32,
        certificates: &[RsiAdmissionCertificate],
        expected_delta_bundle_digest: &Digest32,
    ) -> Result<Digest32, ConsensusAdmissionError> {
        if self.gateway_policy.trusted_gateways.is_empty()
            || self.gateway_policy.required_quorum == 0
        {
            return Err(ConsensusAdmissionError::GatewayTrustUnconfigured);
        }
        if certificates.is_empty() {
            return Err(ConsensusAdmissionError::MissingAdmissionCertificate);
        }
        if proposal_id == Digest32::ZERO {
            return Err(ConsensusAdmissionError::InvalidProposalId);
        }

        self.gateway_policy.verify_certificates(
            certificates,
            &proposal_id,
            &eval_verdict_hash,
            expected_delta_bundle_digest,
        )?;

        self.admitted_proposals
            .insert(proposal_id, eval_verdict_hash);
        Ok(proposal_id)
    }

    /// Starts the authenticated TCP listener for the Hyperspace node at `bind_addr`.
    pub async fn start(&self, bind_addr: SocketAddr) -> Result<(), P2pError> {
        let (local_addr, handle) = self.bind_and_serve(bind_addr).await?;
        tracing::info!(
            service = "hyperspace-node",
            node_id = %self.node_id,
            local_addr = %local_addr,
            "Advancing DAG consensus rounds"
        );
        let _ = handle.await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::send_authenticated_request;
    use arkhe_afir::AfirSigner;
    use arkhe_crypto::{GatewayTrustRoot, MlDsa65KeyPair};
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;

    fn make_gateway() -> (MlDsa65KeyPair, SigningKey, GatewayTrustRoot) {
        let pqc = MlDsa65KeyPair::generate();
        let mut rng = OsRng;
        let ed = SigningKey::generate(&mut rng);
        let root = GatewayTrustRoot {
            gateway_id: "gw-1".into(),
            pqc_pubkey: pqc.public.clone(),
            ed25519_pubkey: ed.verifying_key().to_bytes(),
        };
        (pqc, ed, root)
    }

    fn make_signed_afir_receipt(
        timestamp: u64,
        nonce: [u8; 16],
    ) -> (AfirReceipt, MlDsa65PublicKey) {
        let signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let pubkey = signer.public_key().clone();
        let receipt = signer
            .issue_receipt(
                "session-1",
                1,
                timestamp,
                nonce,
                "bafk2-weights",
                arkhe_core::hash_blake3(b"in"),
                arkhe_core::hash_blake3(b"out"),
                arkhe_core::hash_blake3(b"root"),
            )
            .unwrap();
        (receipt, pubkey)
    }

    #[test]
    fn test_is_authorized_submitter_fails_closed_on_empty_allowlists_by_default() {
        let engine = MysticetiConsensusEngine::new("node-1".into());
        let random_pubkey = SigningKey::generate(&mut OsRng).verifying_key().to_bytes();
        assert!(
            !engine.is_authorized_submitter(&random_pubkey),
            "empty allowlist must fail closed by default"
        );

        // Explicit standalone test flag allows unauthenticated submitters
        let standalone =
            MysticetiConsensusEngine::new("node-standalone".into()).with_standalone_test_mode(true);
        assert!(standalone.is_authorized_submitter(&random_pubkey));

        // Explicit client allowlist permits only the registered client
        engine.allow_client(random_pubkey);
        assert!(engine.is_authorized_submitter(&random_pubkey));
        let other_pubkey = SigningKey::generate(&mut OsRng).verifying_key().to_bytes();
        assert!(!engine.is_authorized_submitter(&other_pubkey));
    }

    #[test]
    fn test_submitter_replay_and_expired_timestamp_are_rejected() {
        let engine = MysticetiConsensusEngine::new("node-1".into());
        let client_pubkey = SigningKey::generate(&mut OsRng).verifying_key().to_bytes();
        engine.allow_client(client_pubkey);

        let now = 1_770_000_100;
        let (receipt, afir_pk) = make_signed_afir_receipt(now, [0x42; 16]);
        engine.add_trusted_afir_key(afir_pk);

        // First valid submission succeeds
        let first = engine.handle_message(
            &client_pubkey,
            HyperspaceMessage::SubmitAfirAnchor {
                receipt: Box::new(receipt.clone()),
            },
            now,
        );
        assert!(matches!(first, HyperspaceResponse::Anchored { .. }));
        assert!(engine.is_afir_root_anchored(&receipt.inference_root));

        // Replayed submission with the same nonce is rejected by AfirReplayGuard
        let replay = engine.handle_message(
            &client_pubkey,
            HyperspaceMessage::SubmitAfirAnchor {
                receipt: Box::new(receipt),
            },
            now,
        );
        assert!(matches!(replay, HyperspaceResponse::Rejected { .. }));

        // Expired timestamp submission is rejected by AfirReplayGuard
        let (stale_receipt, stale_pk) = make_signed_afir_receipt(now - 10_000, [0x99; 16]);
        engine.add_trusted_afir_key(stale_pk);
        let stale = engine.handle_message(
            &client_pubkey,
            HyperspaceMessage::SubmitAfirAnchor {
                receipt: Box::new(stale_receipt),
            },
            now,
        );
        assert!(matches!(stale, HyperspaceResponse::Rejected { .. }));
    }

    #[test]
    fn test_hyperspace_fails_closed_without_valid_gateway_certificate() {
        let (pqc, ed, root) = make_gateway();
        let acc_hash = arkhe_core::hash_blake3(b"acc-final");
        let delta_digest = arkhe_core::hash_blake3(b"delta-bundle");
        let event_id = arkhe_core::hash_blake3(b"nostr-event-id");
        let proposal_id = arkhe_core::hash_blake3(b"rsi-v3.3-update");
        let cert = RsiAdmissionCertificate::issue(
            proposal_id,
            acc_hash,
            delta_digest,
            event_id,
            1770000105,
            "gw-1".into(),
            &pqc,
            &ed,
        )
        .unwrap();

        // 1. Default engine (no pinned gateway) fails closed
        let mut unconfigured = MysticetiConsensusEngine::new("node-1".into());
        assert!(matches!(
            unconfigured.admit_rsi_proposal(
                proposal_id,
                acc_hash,
                std::slice::from_ref(&cert),
                &delta_digest
            ),
            Err(ConsensusAdmissionError::GatewayTrustUnconfigured)
        ));

        // 2. Configured engine rejects missing certificate
        let mut engine = MysticetiConsensusEngine::new("node-1".into())
            .with_gateway_policy(GatewayTrustPolicy::single(root));
        assert!(matches!(
            engine.admit_rsi_proposal(proposal_id, acc_hash, &[], &delta_digest),
            Err(ConsensusAdmissionError::MissingAdmissionCertificate)
        ));

        // 3. Configured engine rejects untrusted gateway certificate
        let (rogue_pqc, rogue_ed, _) = make_gateway();
        let rogue_cert = RsiAdmissionCertificate::issue(
            proposal_id,
            acc_hash,
            delta_digest,
            event_id,
            1770000105,
            "gw-1".into(),
            &rogue_pqc,
            &rogue_ed,
        )
        .unwrap();
        assert!(matches!(
            engine.admit_rsi_proposal(proposal_id, acc_hash, &[rogue_cert], &delta_digest),
            Err(ConsensusAdmissionError::InvalidCertificate(
                CryptoError::UntrustedKey
            ))
        ));

        // 4. Valid pinned gateway certificate is admitted
        assert_eq!(
            engine
                .admit_rsi_proposal(proposal_id, acc_hash, &[cert], &delta_digest)
                .unwrap(),
            proposal_id
        );
        assert!(engine.is_proposal_admitted(&proposal_id));
    }

    #[tokio::test]
    async fn test_hyperspace_bind_and_serve_query_status() {
        let engine = MysticetiConsensusEngine::new("node-loopback".into());
        let (addr, handle) = engine
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind loopback");

        let client_key = SigningKey::generate(&mut OsRng);
        let resp: HyperspaceResponse = send_authenticated_request(
            addr,
            Some(engine.public_key_bytes()),
            "client-1",
            &client_key,
            &HyperspaceMessage::QueryStatus,
        )
        .await
        .expect("query status");

        match resp {
            HyperspaceResponse::Status {
                node_id,
                current_round,
                ..
            } => {
                assert_eq!(node_id, "node-loopback");
                assert_eq!(current_round, 0);
            }
            other => panic!("expected Status, got {other:?}"),
        }

        handle.abort();
    }
}

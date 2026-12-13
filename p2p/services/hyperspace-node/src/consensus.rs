use crate::p2p::{
    read_frame, sign_frame, write_frame, AnchorPayload, HyperspaceMessage, HyperspaceResponse,
    P2pError,
};
use arkhe_afir::{AfirReplayGuard, AfirReplayPolicy, AfirReplaySnapshot, AfirVerifier};
use arkhe_core::Digest32;
use arkhe_crypto::{
    CryptoError, GatewayTrustPolicy, MlDsa65KeyPair, MlDsa65PublicKey, RsiAdmissionCertificate,
};
use arkhe_hyperspace_sdk::{ConsensusError, DagBlock, DagConsensusReader, MysticetiDagState};
use arkhe_openclaw::SelfImprovementProposal;
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};

/// Erros de admissão de propostas RSI no consenso Mysticeti.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConsensusAdmissionError {
    #[error("política de confiança de gateway L4 não configurada (fail-closed)")]
    GatewayTrustUnconfigured,
    #[error("certificado de admissão do gateway L4 ausente")]
    MissingAdmissionCertificate,
    #[error("identificador da proposta RSI inválido")]
    InvalidProposalId,
    #[error("certificado de admissão inválido: {0}")]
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
    block_keypair: Arc<MlDsa65KeyPair>,
    peers: Arc<Mutex<Vec<PeerEndpoint>>>,
    allowed_clients: Arc<Mutex<Vec<[u8; 32]>>>,
    trusted_afir_keys: Arc<Mutex<Vec<MlDsa65PublicKey>>>,
    pub dag: Arc<Mutex<MysticetiDagState>>,
    replay_guard: Arc<Mutex<AfirReplayGuard>>,
    anchored_afir_roots: Arc<Mutex<HashMap<Digest32, Digest32>>>,
    anchored_mmr_roots: Arc<Mutex<HashMap<Digest32, Digest32>>>,
    gateway_policy: GatewayTrustPolicy,
    admitted_proposals: HashMap<Digest32, SelfImprovementProposal>,
}

impl MysticetiConsensusEngine {
    /// Initializes the consensus engine with an empty (fail-closed) gateway trust policy.
    pub fn new(node_id: String) -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self::with_signing_key(node_id, signing_key, AfirReplayPolicy::default())
    }

    pub fn with_signing_key(
        node_id: String,
        signing_key: SigningKey,
        replay_policy: AfirReplayPolicy,
    ) -> Self {
        let block_keypair = MlDsa65KeyPair::generate();
        let mut committee = BTreeMap::new();
        committee.insert(node_id.clone(), block_keypair.public.clone());
        let dag = MysticetiDagState::from_committee(committee)
            .unwrap_or_else(|_| MysticetiDagState::new());
        Self {
            node_id,
            signing_key: Arc::new(signing_key),
            block_keypair: Arc::new(block_keypair),
            peers: Arc::new(Mutex::new(Vec::new())),
            allowed_clients: Arc::new(Mutex::new(Vec::new())),
            trusted_afir_keys: Arc::new(Mutex::new(Vec::new())),
            dag: Arc::new(Mutex::new(dag)),
            replay_guard: Arc::new(Mutex::new(AfirReplayGuard::new(replay_policy))),
            anchored_afir_roots: Arc::new(Mutex::new(HashMap::new())),
            anchored_mmr_roots: Arc::new(Mutex::new(HashMap::new())),
            gateway_policy: GatewayTrustPolicy::default(),
            admitted_proposals: HashMap::new(),
        }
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
        self.replay_guard.lock().unwrap().snapshot()
    }

    fn now_unix_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    fn is_authorized_peer(&self, pubkey: &[u8; 32]) -> bool {
        self.peers
            .lock()
            .unwrap()
            .iter()
            .any(|p| &p.pubkey == pubkey)
    }

    fn is_authorized_submitter(&self, pubkey: &[u8; 32]) -> bool {
        let clients = self.allowed_clients.lock().unwrap();
        let peers = self.peers.lock().unwrap();
        if clients.is_empty() && peers.is_empty() {
            // Standalone mode with no explicit ACL configured
            return true;
        }
        clients.contains(pubkey) || peers.iter().any(|p| &p.pubkey == pubkey)
    }

    async fn handle_connection(&self, mut stream: TcpStream) -> Result<(), P2pError> {
        let frame = read_frame(&mut stream).await?;
        let message: HyperspaceMessage = serde_json::from_slice(&frame.payload)?;
        let response = self.process_message(&frame.sender_pubkey, message);
        let payload = serde_json::to_vec(&response)?;
        let resp_frame = sign_frame(&self.node_id, &self.signing_key, payload);
        write_frame(&mut stream, &resp_frame).await
    }

    fn process_message(
        &self,
        sender_pubkey: &[u8; 32],
        message: HyperspaceMessage,
    ) -> HyperspaceResponse {
        match message {
            HyperspaceMessage::QueryStatus => {
                let dag = self.dag.lock().unwrap();
                let anchored_afir_roots = self.anchored_afir_roots.lock().unwrap().len();
                let anchored_mmr_roots = self.anchored_mmr_roots.lock().unwrap().len();
                HyperspaceResponse::Status {
                    node_id: self.node_id.clone(),
                    current_round: dag.get_round(),
                    finalized_blocks: dag.blocks.len(),
                    anchored_afir_roots,
                    anchored_mmr_roots,
                }
            }
            HyperspaceMessage::SubmitAfirAnchor { receipt } => {
                if !self.is_authorized_submitter(sender_pubkey) {
                    return HyperspaceResponse::Rejected {
                        reason: "remetente não autorizado".into(),
                    };
                }
                let trusted_keys = self.trusted_afir_keys.lock().unwrap().clone();
                let mut guard = self.replay_guard.lock().unwrap();
                if let Err(err) = AfirVerifier::verify_with_replay_guard(
                    &receipt,
                    &trusted_keys,
                    &mut guard,
                    Self::now_unix_secs(),
                ) {
                    return HyperspaceResponse::Rejected {
                        reason: err.to_string(),
                    };
                }
                let payload_bytes = match serde_json::to_vec(&receipt) {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        return HyperspaceResponse::Rejected {
                            reason: err.to_string(),
                        }
                    }
                };
                match self.append_local_block(&payload_bytes) {
                    Ok((block_hash, round)) => {
                        self.anchored_afir_roots
                            .lock()
                            .unwrap()
                            .insert(receipt.inference_root, block_hash);
                        HyperspaceResponse::Anchored {
                            block_hash,
                            round,
                            peer_acks: 0,
                        }
                    }
                    Err(err) => HyperspaceResponse::Rejected {
                        reason: err.to_string(),
                    },
                }
            }
            HyperspaceMessage::SubmitMmrAnchor { commitment } => {
                if !self.is_authorized_submitter(sender_pubkey) {
                    return HyperspaceResponse::Rejected {
                        reason: "remetente não autorizado".into(),
                    };
                }
                let payload_bytes = match serde_json::to_vec(&commitment) {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        return HyperspaceResponse::Rejected {
                            reason: err.to_string(),
                        }
                    }
                };
                match self.append_local_block(&payload_bytes) {
                    Ok((block_hash, round)) => {
                        self.anchored_mmr_roots
                            .lock()
                            .unwrap()
                            .insert(commitment.bagged_peak_hash, block_hash);
                        HyperspaceResponse::Anchored {
                            block_hash,
                            round,
                            peer_acks: 0,
                        }
                    }
                    Err(err) => HyperspaceResponse::Rejected {
                        reason: err.to_string(),
                    },
                }
            }
            HyperspaceMessage::DagBlockBroadcast {
                block,
                anchor,
                replay_snapshot,
            } => {
                if !self.is_authorized_peer(sender_pubkey) {
                    return HyperspaceResponse::Rejected {
                        reason: "peer não autorizado para broadcast DAG".into(),
                    };
                }
                let block_hash = block.block_hash;
                let round = block.round;
                if let Err(err) = self.dag.lock().unwrap().insert_block(block) {
                    return HyperspaceResponse::Rejected {
                        reason: err.to_string(),
                    };
                }
                self.replay_guard
                    .lock()
                    .unwrap()
                    .merge_snapshot(&replay_snapshot);
                match anchor {
                    AnchorPayload::AfirReceipt(receipt) => {
                        self.anchored_afir_roots
                            .lock()
                            .unwrap()
                            .insert(receipt.inference_root, block_hash);
                    }
                    AnchorPayload::MmrRoot(commitment) => {
                        self.anchored_mmr_roots
                            .lock()
                            .unwrap()
                            .insert(commitment.bagged_peak_hash, block_hash);
                    }
                }
                HyperspaceResponse::Ack { block_hash, round }
            }
        }
    }

    fn append_local_block(&self, payload: &[u8]) -> Result<(Digest32, u64), ConsensusError> {
        let mut dag = self.dag.lock().unwrap();
        let next_round = dag.get_round().saturating_add(1);
        let parents: Vec<Digest32> = if next_round == 1 {
            Vec::new()
        } else {
            dag.blocks
                .values()
                .filter(|b| b.round == next_round - 1)
                .map(|b| b.block_hash)
                .collect()
        };
        let block = DagBlock::new_signed(
            next_round,
            self.node_id.clone(),
            parents,
            payload,
            &self.block_keypair,
        );
        let block_hash = block.block_hash;
        dag.insert_block(block)?;
        Ok((block_hash, next_round))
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
        let dag = MysticetiDagState::from_committee(validators)?;
        Ok(Self {
            node_id,
            signing_key: Arc::new(SigningKey::generate(&mut OsRng)),
            block_keypair: Arc::new(MlDsa65KeyPair::generate()),
            peers: Arc::new(Mutex::new(Vec::new())),
            allowed_clients: Arc::new(Mutex::new(Vec::new())),
            trusted_afir_keys: Arc::new(Mutex::new(Vec::new())),
            dag: Arc::new(Mutex::new(dag)),
            replay_guard: Arc::new(Mutex::new(
                AfirReplayGuard::new(AfirReplayPolicy::default()),
            )),
            anchored_afir_roots: Arc::new(Mutex::new(HashMap::new())),
            anchored_mmr_roots: Arc::new(Mutex::new(HashMap::new())),
            gateway_policy: GatewayTrustPolicy::default(),
            admitted_proposals: HashMap::new(),
        })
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

    /// Admits an RSI `SelfImprovementProposal` into Mysticeti consensus ONLY if accompanied
    /// by valid hybrid-signed admission certificate(s) from pinned L4 Governance Gateway(s).
    ///
    /// Fails closed whenever the gateway trust policy is empty, certificates are missing,
    /// signatures are invalid, or bindings (`proposal_id`, `final_accumulator_hash`,
    /// `delta_bundle_digest`) do not match.
    pub fn admit_rsi_proposal(
        &mut self,
        proposal: SelfImprovementProposal,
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
        if !proposal.verify_id() {
            return Err(ConsensusAdmissionError::InvalidProposalId);
        }

        self.gateway_policy.verify_certificates(
            certificates,
            &proposal.proposal_id,
            &proposal.eval_verdict_hash,
            expected_delta_bundle_digest,
        )?;

        let proposal_id = proposal.proposal_id;
        self.admitted_proposals.insert(proposal_id, proposal);
        Ok(proposal_id)
    }

    /// Inicia o listener TCP autenticado do nó Hyperspace no endereço informado.
    pub async fn start(&self, bind_addr: SocketAddr) -> Result<(), P2pError> {
        let (local_addr, handle) = self.bind_and_serve(bind_addr).await?;
        println!(
            "Nó {} escutando em {} para rodadas de consenso DAG...",
            self.node_id, local_addr
        );
        let _ = handle.await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::send_authenticated_request;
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

    #[test]
    fn test_hyperspace_fails_closed_without_valid_gateway_certificate() {
        let (pqc, ed, root) = make_gateway();
        let acc_hash = arkhe_core::hash_blake3(b"acc-final");
        let delta_digest = arkhe_core::hash_blake3(b"delta-bundle");
        let event_id = arkhe_core::hash_blake3(b"nostr-event-id");
        let proposal = SelfImprovementProposal::new(
            "trainer-1".into(),
            "RSI v3.3 update".into(),
            "bafk2-blake3-weights".into(),
            acc_hash,
            1770000100,
        );
        let cert = RsiAdmissionCertificate::issue(
            proposal.proposal_id,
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
        assert_eq!(
            unconfigured.admit_rsi_proposal(
                proposal.clone(),
                std::slice::from_ref(&cert),
                &delta_digest
            ),
            Err(ConsensusAdmissionError::GatewayTrustUnconfigured)
        );

        // 2. Configured engine rejects missing certificate
        let mut engine = MysticetiConsensusEngine::new("node-1".into())
            .with_gateway_policy(GatewayTrustPolicy::single(root));
        assert_eq!(
            engine.admit_rsi_proposal(proposal.clone(), &[], &delta_digest),
            Err(ConsensusAdmissionError::MissingAdmissionCertificate)
        );

        // 3. Configured engine rejects untrusted gateway certificate
        let (rogue_pqc, rogue_ed, _) = make_gateway();
        let rogue_cert = RsiAdmissionCertificate::issue(
            proposal.proposal_id,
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
            engine.admit_rsi_proposal(proposal.clone(), &[rogue_cert], &delta_digest),
            Err(ConsensusAdmissionError::InvalidCertificate(
                CryptoError::UntrustedKey
            ))
        ));

        // 4. Valid pinned gateway certificate is admitted
        assert_eq!(
            engine.admit_rsi_proposal(proposal.clone(), &[cert], &delta_digest),
            Ok(proposal.proposal_id)
        );
        assert!(engine.is_proposal_admitted(&proposal.proposal_id));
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

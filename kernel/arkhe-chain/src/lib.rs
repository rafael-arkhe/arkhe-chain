//! Tip-extending chain state for Arkhe.
//!
//! Admission is [`ArkheNode::ingest`]. The transaction payload is the
//! canonical CBOR of [`arkhe_core::decision::DecisionVerdict`]
//! (`AKG:VERDICT:v1`): one map whose keys are `version`, `subject`,
//! `event_type`, `policy_id`, `policy_digest`, `rule_id`, `decision`
//! (`ALLOW` or `REJECT`), and `reason` (`RULE_ALLOWED`, `RULE_REJECTED`,
//! `NO_RULE_MATCHED`, `POLICY_UNAVAILABLE`, or `EMERGENCY_STOP`). Only
//! `RULE_ALLOWED` is an allow. The verdict `subject` must equal
//! [`Transaction::subject`]. A 3,309-byte `signature_mldsa` is an ML-DSA-65
//! signature over the transaction fields, checked with the account's ML-DSA
//! public key. An empty field is rejected and does not move a balance. The
//! sender must also present an Ed25519 signature over the transaction subject.
//! A missing or invalid sender signature does not move a balance. This crate has no `ArkheChain` type and no
//! `ingest_transaction` function.
//!
//! Balances move only through checked debits and credits. The MMR root is
//! `arkhe_verify_core::rbb::mmr::Frontier`. A liquidação verifica provas Groth16
//! via [`EvmStaticCallGroth16Verifier`] (`eth_call`) e encaminha transações via
//! [`HttpSettlementRpc`] (quando [`SettlementBridgeConfig`] está configurado) ou
//! ao `arkhe-anchor-gateway` por meio de [`GatewaySettlementRpc`] (quando
//! [`SettlementConfig`] está configurado), falhando fechado com `VerifierAbsent`
//! quando não configurada.

mod anchor;
mod attest;
mod audit_bundle;
mod codec;
mod consensus;
mod contingency;
mod error;
mod ethereum;
mod halt;
#[path = "libp2p_facade.rs"]
pub mod libp2p;
mod operator;
mod p2p;
mod persist;
mod proof_verification;
mod rekor_trust;
mod rekor_witness;
mod replay_log;
mod rfc6962;
mod state;
mod tx;
mod validity;
mod validity_bridge;

pub use anchor::{
    btc_op_return, build_btc_merkle_branch, check_btc_op_return, compute_btc_merkle_root,
    double_sha256, validate_bitcoin_custody_env, AbsentBitcoinTransport, AnchorGatewayClient,
    AnchorPlan, AnchorProof, AnchorPublisher, BitcoinAnchorTransport, BitcoinBroadcastPolicy,
    BitcoinChainPolicy, HttpAnchorGatewayClient, HttpBitcoinRpc, HttpPsbtHsmSigner, PsbtSigner,
    BITCOIN_ERR_MISSING_OR_INVALID_FEE, BTC_OP_RETURN_LEN, FORBIDDEN_BITCOIN_PRIVKEY_ENV_VARS,
    MAX_BITCOIN_TX_BYTES, MAX_HEADER_CHAIN_DEPTH, MAX_MERKLE_BRANCH_DEPTH, POW_LIMIT_BITS_MAINNET,
};
pub use arkhe_p2p_guard::P2pGuardPolicy;
pub use arkhe_verify_core::anchor_attestation::{
    AnchorAttestation, AnchorChain, AnchorTimestampProof, AnchorTrustPolicy, AnchorWitnessSignature,
};
pub use attest::{
    build_rotation_proof, check_rotation, sign_attestation, AttestOp, AttestPolicy, AttestRegistry,
    AttestStatus, Attestation, Claim, Grant, Receipt, Role, RotationOutcome, ATTEST_AUDIENCE,
    ATTEST_MAX_OPS_PER_BLOCK, ATTEST_MAX_RECORDS, ATTEST_POOL_CAPACITY, ATTEST_SCHEME_ED25519,
    ATTEST_SIGNER_QUOTA, ATTEST_VERSION, MAX_LEAVES,
};
pub use audit_bundle::{
    AuditBundle, AuditInclusionProof, BundleReceipt, ExternalAnchoringProof,
    OfflineVerificationBundle, RegistryCheckpoint, OFFLINE_BUNDLE_VERSION,
};
pub use codec::{decode_block, encode_block, proposer_message};
pub use consensus::{
    bft_commit, commit_verdict_from_precommits, precommit_to_canonical_vote, total_validator_power,
    CanonicalVote, CertifiedVote, CommitVerdict, ConsensusCoreError, EquivocationEvidence,
    QuorumCertificate, SlashRecord, ValidatorRegistry, ValidatorSet, ViewChangeConfig,
    ViewChangeDriver, VoteType, CANONICAL_CHAIN_ID,
};
pub use contingency::{hold_for_absent_verifier, SettlementContingency};
pub use error::ChainError;
pub use ethereum::{
    build_single_leaf_mpt_proof, encode_rlp_bytes, encode_rlp_list, ethereum_link,
    ethereum_link_commitment, ethereum_link_preimage, ethereum_link_with_proof, keccak256,
    verify_mpt_proof, AbsentExecutionRpc, BeaconBlockHeader, BeaconTrustAnchor, EthStorageProof,
    EthereumExecutionId, EthereumLink, EthereumSettlementProof, ExecutionRpc,
    FinalizedExecutionHeader, HttpExecutionRpc, RpcAuth, ETH_BLS_DST, ETH_LINK_DOMAIN,
    MAX_FINALITY_BRANCH_DEPTH, MAX_MPT_DEPTH, MAX_MPT_NODE_BYTES, MAX_SYNC_COMMITTEE_SIZE,
};
pub use halt::load_emergency_halt;
pub use operator::{
    encode_attestation_list, encode_tx_list, format_genesis, format_status, genesis_fingerprint,
    genesis_peer_lines, ingest_tx_list, next_status_line, parse_configured_peer, parse_genesis,
    parse_genesis_grants, parse_secret_hex, read_operator_files, read_peer_file, read_status,
    run_operator, submit_attestation_list, ChainStatus, GenesisFingerprint, InboxFile,
    OperatorHandle, OperatorRequest, PeerFile,
};
pub use p2p::{
    attest_configured, attest_with_view_change, import_synced, spawn_server, spawn_server_on,
    spawn_server_with_policy, submit_precommit, submit_tx, sync_canonical, sync_configured,
    ConfiguredPeer, SyncServer, PRECOMMIT_PROTOCOL, SYNC_PROTOCOL, TX_PROTOCOL,
};
#[cfg(any(test, feature = "test-stubs"))]
pub use proof_verification::UndeployedVerifier;
pub use proof_verification::{
    check_shape, encode_bn254_seal, ArkworksBn254Groth16Verifier, Bn254VerifyingKey,
    EvmStaticCallGroth16Verifier, Groth16Verifier, RejectingVerifier, DEFAULT_EVM_VERIFIER_TIMEOUT,
    PHASE0_SELECTOR, SEAL_LEN,
};
pub use rekor_witness::{
    build_hashedrekord_request, build_hashedrekord_submission, hashedrekord_sha256_digest,
    synthetic_witness_for_digest, verify_live_witness_rekor_log, verify_recorded_witness,
    verify_recorded_witness_rekor_log, verify_recorded_witness_with_root,
    witness_from_rekor_entry_json, FileRekorWitnessStore, HttpRekorSubmitter, RekorEntrySigner,
    RekorInclusionWitness, RekorSubmitter, RekorWitnessStore, DEFAULT_REKOR_BASE_URL,
    DEFAULT_REKOR_CONNECT_TIMEOUT, DEFAULT_REKOR_ORIGIN, DEFAULT_REKOR_TIMEOUT,
    MAX_REKOR_RESPONSE_BYTES, REKOR_ERR_CROSS_ORIGIN_LOCATION, REKOR_ERR_INVALID_ENDPOINT_URL,
    REKOR_ERR_REDIRECT_REJECTED, REKOR_ERR_RESPONSE_TOO_LARGE,
};
pub use replay_log::{format_replay, parse_replay, ReplayRecord};
pub use state::{apply_transfer, ChainState, GENESIS_ACCOUNT, GENESIS_SUPPLY};
pub use tx::{
    block_hash, mldsa_message, sign_mldsa, Block, BlockHeader, Transaction, MLDSA65_CONTEXT,
    MLDSA65_PK_LEN, MLDSA65_SIG_LEN,
};
pub use validity::{load_circuit, read_journal, ProofJournal, ValidityCircuit};
#[cfg(any(test, feature = "test-stubs"))]
pub use validity_bridge::AbsentRpc;
pub use validity_bridge::{
    proof_scheme_bn254_groth16_tee_v1, GatewaySettlementConfig, GatewaySettlementRpc,
    HttpSettlementRpc, RpcOutcome, SettleRequest, SettlementBridgeConfig, SettlementConfig,
    SettlementRpc, SettlementTxSigner, ValidityBridge, DEFAULT_SETTLEMENT_MAX_POLL_ATTEMPTS,
    DEFAULT_SETTLEMENT_POLL_INTERVAL, DEFAULT_SETTLEMENT_TIMEOUT, SETTLEMENT_GATEWAY_TOKEN_ENV,
    SETTLEMENT_SIGNED_TX_ENV,
};

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use libp2p::identity::ed25519;

const MAX_TX_PER_BLOCK: usize = 250;
const MEMPOOL_CAPACITY: usize = 1000;
/// Cota máxima de transações pendentes por remetente na mempool.
pub const MAX_MEMPOOL_PER_SENDER: usize = 64;
const DEFAULT_ROUND_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy)]
struct RoundState {
    current_round: u64,
    round_started_at: Instant,
}

struct Inner {
    mempool: VecDeque<Transaction>,
    /// Attestation ops waiting for a block. Kept in memory only.
    attest_pool: VecDeque<AttestOp>,
    state: ChainState,
    blocks: HashMap<[u8; 32], Vec<u8>>,
    by_height: BTreeMap<u64, [u8; 32]>,
    emergency_halt: bool,
    last_replay: Option<ReplayRecord>,
    contingency: Option<SettlementContingency>,
    settlement: Option<SettlementConfig>,
    sync_resume: Option<p2p::SyncResume>,
    forks: Vec<[u8; 32]>,
    fork_blocks: Vec<Vec<u8>>,
    precommits: BTreeMap<(u64, String), StoredPrecommit>,
    round_tracker: BTreeMap<u64, RoundState>,
    round_timeout: Duration,
    ethereum_links: BTreeMap<u64, persist::StoredEthereumLink>,
    ethereum_attestations: BTreeMap<u64, [u8; 32]>,
    committed: u64,
    genesis_hash: [u8; 32],
}

/// Local finality by depth. This is not a CometBFT commit: a round here is
/// only an integer bound into the precommit, and there is no `CanonicalVote`.
/// `depth` is the number of canonical blocks above `height`; the tip has depth 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finality {
    pub height: u64,
    pub depth: u64,
}

#[derive(Clone)]
pub struct Account {
    pub id: String,
    pub public_key: [u8; 32],
    pub mldsa_public_key: Option<[u8; MLDSA65_PK_LEN]>,
}

pub struct ArkheNode {
    node_id: String,
    signer: ed25519::Keypair,
    validators: BTreeMap<String, ed25519::PublicKey>,
    genesis_hash: [u8; 32],
    inner: Mutex<Inner>,
    store: Mutex<Option<PathBuf>>,
    settlement_bridge: Mutex<Option<SettlementBridgeConfig>>,
}

/// A validator id bound to an Ed25519 public key. This is not an ML-DSA key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Validator {
    pub id: String,
    pub public_key: [u8; 32],
}

/// One validator the node will dial. This is not a discovered network peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedPeer {
    pub validator_id: String,
    pub peer_id: libp2p::PeerId,
}

/// The only chain id this process will admit on a new precommit.
pub const CHAIN_ID: &str = "arkhe-chain";

/// A local Ed25519 attestation. This is not a CometBFT `CanonicalVote`.
/// [`precommit_message`] binds `AKG:CHAIN:PRECOMMIT:v4`, the height, the round,
/// the block hash, a one-part header whose hash is that block, and
/// [`CHAIN_ID`]. The block is not split. Each configured validator has weight
/// one. One validator keeps a single vote per height: a later round for the
/// same hash replaces it, and an earlier round is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Precommit {
    pub validator_id: String,
    pub height: u64,
    pub round: u64,
    pub block_hash: [u8; 32],
    /// Accepted only when this is 1.
    pub parts: u32,
    /// Accepted only when this equals `block_hash`.
    pub part_hash: [u8; 32],
    /// Accepted only when this equals [`CHAIN_ID`].
    pub chain_id: String,
    pub signature: [u8; 64],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StoredPrecommit {
    pub(crate) round: u64,
    pub(crate) block_hash: [u8; 32],
    pub(crate) signature: [u8; 64],
    /// 1 is the pre-round preimage, 2 binds the round, 3 also binds the part header.
    pub(crate) preimage: u8,
}

#[derive(Debug)]
pub struct Proposal {
    pub block: Option<Block>,
    pub rejected: Vec<ChainError>,
}

impl ArkheNode {
    pub fn new(
        node_id: &str,
        secret_key: &[u8; 32],
        validators: Vec<Validator>,
        accounts: Vec<Account>,
    ) -> Result<Self, ChainError> {
        Self::new_with_grants(node_id, secret_key, validators, accounts, Vec::new())
    }

    /// `new` plus the role grants of the attestation policy. The grants are
    /// part of the genesis hash. Without grants the hash is the one `new`
    /// gives, and no approval can be executed.
    pub fn new_with_grants(
        node_id: &str,
        secret_key: &[u8; 32],
        validators: Vec<Validator>,
        accounts: Vec<Account>,
        grants: Vec<Grant>,
    ) -> Result<Self, ChainError> {
        if !tx::account_id(node_id) {
            return Err(ChainError::BadAccount);
        }
        let genesis_hash = operator::genesis_hash(&validators, &accounts, &grants)?;
        let validators = parse_validators(validators)?;
        let signer = signer_from(secret_key)?;
        match validators.get(node_id) {
            Some(public) if public == &signer.public() => {}
            Some(_) => return Err(ChainError::BadProposerKey),
            None => return Err(ChainError::NotProposer),
        }
        let mut state = ChainState::with_accounts(accounts)?;
        state.configure_attest(genesis_hash, grants)?;
        Ok(Self {
            node_id: node_id.to_string(),
            signer,
            validators,
            genesis_hash,
            inner: Mutex::new(Inner {
                mempool: VecDeque::with_capacity(MEMPOOL_CAPACITY),
                attest_pool: VecDeque::new(),
                state,
                blocks: HashMap::new(),
                by_height: BTreeMap::new(),
                emergency_halt: false,
                last_replay: None,
                contingency: None,
                settlement: None,
                sync_resume: None,
                forks: Vec::new(),
                fork_blocks: Vec::new(),
                precommits: BTreeMap::new(),
                round_tracker: BTreeMap::new(),
                round_timeout: DEFAULT_ROUND_TIMEOUT,
                ethereum_links: BTreeMap::new(),
                ethereum_attestations: BTreeMap::new(),
                committed: 0,
                genesis_hash,
            }),
            store: Mutex::new(None),
            settlement_bridge: Mutex::new(None),
        })
    }

    /// Open a chain file. A missing file starts at genesis and is created.
    /// An existing file is replayed from genesis and refused when the stored
    /// accounts, nonces, account keys, tip, MMR peaks, recorded forks,
    /// precommits, or execution citations differ from that replay. A recorded
    /// fork is imported again
    /// and must come back as `Fork`. A stored precommit is checked again and
    /// does not commit the height. Neither replaces the canonical tip.
    pub fn open(
        path: impl AsRef<Path>,
        node_id: &str,
        secret_key: &[u8; 32],
        validators: Vec<Validator>,
        accounts: Vec<Account>,
    ) -> Result<Self, ChainError> {
        Self::open_with_grants(path, node_id, secret_key, validators, accounts, Vec::new())
    }

    /// `open` plus the role grants of the attestation policy. The registry
    /// is not stored apart from the blocks: the replay rebuilds it, and each
    /// header root is checked against it.
    pub fn open_with_grants(
        path: impl AsRef<Path>,
        node_id: &str,
        secret_key: &[u8; 32],
        validators: Vec<Validator>,
        accounts: Vec<Account>,
        grants: Vec<Grant>,
    ) -> Result<Self, ChainError> {
        let path = path.as_ref().to_path_buf();
        let node = Self::new_with_grants(node_id, secret_key, validators, accounts, grants)?;
        if path.exists() {
            let bytes = std::fs::read(&path).map_err(|_| ChainError::Snapshot)?;
            let snap = persist::decode_snapshot(&bytes)?;
            if let Some(stored) = snap.genesis {
                if stored != node.genesis_hash {
                    return Err(ChainError::Genesis);
                }
            }
            for block in &snap.blocks {
                node.import_block(block)?;
            }
            let inner = node.lock()?;
            if inner.state.height != snap.height
                || inner.state.tip != snap.tip
                || inner.state.frontier.count != snap.mmr_count
                || inner.state.frontier.peaks != snap.peaks
                || inner.state.balance_map() != &snap.balances
                || inner.state.nonce_map() != &snap.nonces
                || inner.state.account_keys() != &snap.ed25519
                || inner.state.account_mldsa() != &snap.mldsa
            {
                return Err(ChainError::Snapshot);
            }
            drop(inner);
            for fork in &snap.forks {
                if !matches!(node.import_block(fork), Err(ChainError::Fork)) {
                    return Err(ChainError::Snapshot);
                }
            }
            let inner = node.lock()?;
            let recorded = snap
                .forks
                .iter()
                .map(|bytes| tx::block_hash(bytes))
                .collect::<Vec<_>>();
            if inner.forks != recorded || inner.fork_blocks != snap.forks {
                return Err(ChainError::Snapshot);
            }
            drop(inner);
            for decoded in &snap.precommits {
                if node
                    .store_precommit(&decoded.vote, decoded.preimage)
                    .is_err()
                {
                    return Err(ChainError::Snapshot);
                }
            }
            let inner = node.lock()?;
            let recorded = snap
                .precommits
                .iter()
                .map(|decoded| {
                    (
                        (decoded.vote.height, decoded.vote.validator_id.clone()),
                        StoredPrecommit {
                            round: decoded.vote.round,
                            block_hash: decoded.vote.block_hash,
                            signature: decoded.vote.signature,
                            preimage: decoded.preimage,
                        },
                    )
                })
                .collect::<BTreeMap<_, _>>();
            if inner.precommits != recorded || snap.precommits.len() != recorded.len() {
                return Err(ChainError::Snapshot);
            }
            drop(inner);
            for (height, stored) in &snap.ethereum_links {
                node.cite_ethereum_execution(*height, stored.execution)
                    .map_err(|_| ChainError::Snapshot)?;
                if let Some(digest) = stored.proof_digest {
                    if let Some(entry) = node.lock()?.ethereum_links.get_mut(height) {
                        entry.proof_digest = Some(digest);
                    }
                }
            }
            if node.lock()?.ethereum_links != snap.ethereum_links {
                return Err(ChainError::Snapshot);
            }
            for (height, digest) in &snap.ethereum_attestations {
                if *digest == [0u8; 32] || !snap.ethereum_links.contains_key(height) {
                    return Err(ChainError::Snapshot);
                }
            }
            node.lock()?.ethereum_attestations = snap.ethereum_attestations;
            for tx in snap.mempool {
                node.ingest(tx)?;
            }
            if let Some(saved) = snap.sync {
                node.lock()?.sync_resume = Some(p2p::SyncResume {
                    remote_tip: saved.remote_tip,
                    cursor: saved.cursor,
                    blocks: saved.blocks,
                });
            }
            // A height in a snapshot is a claim, not a quorum certificate.
            // Replay every claimed commit using the verified stored votes.
            for height in 1..=snap.committed {
                node.bft_commit(height).map_err(|_| ChainError::Snapshot)?;
            }
        }
        node.checkpoint_to(&path)?;
        *node.store.lock().map_err(|_| ChainError::LockPoisoned)? = Some(path);
        Ok(node)
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Libp2p peer id of this validator's Ed25519 key. Sync listens as this id.
    pub fn peer_id(&self) -> libp2p::PeerId {
        validator_peer_id(&self.signer.public())
    }

    /// Validators this node can sync from. There is no discovery: the list is
    /// exactly the Ed25519 keys passed to `new` or `open`, in validator-id order.
    pub fn accepted_peers(&self) -> Vec<AcceptedPeer> {
        self.validators
            .iter()
            .map(|(validator_id, public)| AcceptedPeer {
                validator_id: validator_id.clone(),
                peer_id: validator_peer_id(public),
            })
            .collect()
    }

    pub(crate) fn network_keypair(&self) -> libp2p::identity::Keypair {
        libp2p::identity::Keypair::from(self.signer.clone())
    }

    pub(crate) fn accepts_peer(&self, peer: &libp2p::PeerId) -> bool {
        self.accepted_peers()
            .iter()
            .any(|accepted| &accepted.peer_id == peer)
    }

    pub fn emergency_halt(&self) -> Result<bool, ChainError> {
        Ok(self.lock()?.emergency_halt)
    }

    /// Apply a properties document. A document that does not parse leaves the
    /// node halted.
    pub fn apply_emergency_halt(&self, text: &str) -> Result<bool, ChainError> {
        match load_emergency_halt(text) {
            Ok(halt) => {
                self.lock()?.emergency_halt = halt;
                Ok(halt)
            }
            Err(error) => {
                if let Ok(mut inner) = self.lock() {
                    inner.emergency_halt = true;
                }
                Err(error)
            }
        }
    }

    pub fn last_replay(&self) -> Result<Option<ReplayRecord>, ChainError> {
        Ok(self.lock()?.last_replay.clone())
    }

    pub fn ingest(&self, tx: Transaction) -> Result<(), ChainError> {
        let path = self.store_path()?;
        let mut inner = self.lock()?;
        if inner.emergency_halt {
            return Err(ChainError::EmergencyHalt);
        }
        let mut trial = inner.state.clone();
        let mut sender_queued = 0usize;
        for queued in inner
            .mempool
            .iter()
            .filter(|queued| queued.sender == tx.sender)
        {
            sender_queued += 1;
            if sender_queued >= MAX_MEMPOOL_PER_SENDER {
                return Err(ChainError::SenderMempoolQuotaExceeded);
            }
            trial.apply_tx(queued)?;
        }
        trial.apply_tx(&tx)?;
        if inner.mempool.len() >= MEMPOOL_CAPACITY {
            return Err(ChainError::MempoolFull);
        }
        inner.mempool.push_back(tx);
        if let Some(path) = path.as_deref() {
            let written = encode_from(&inner.state, &inner, &inner.mempool)
                .and_then(|encoded| persist::write_atomic(path, &encoded));
            if let Err(error) = written {
                inner.mempool.pop_back();
                return Err(error);
            }
        }
        Ok(())
    }

    /// BLAKE3 of the validator, account and grant lines this node opened with.
    pub fn genesis_hash(&self) -> [u8; 32] {
        self.genesis_hash
    }

    /// Queue a signed attestation for the next block this node seals. It is
    /// tried at the next height, after the ops already queued. Nothing is
    /// in the registry until a block carries it.
    pub fn submit_attestation(&self, att: Attestation) -> Result<[u8; 32], ChainError> {
        let id = att.id();
        self.queue_op(AttestOp::Admit(att))?;
        Ok(id)
    }

    /// Queue the single use of an approval for the next block this node
    /// seals. The op is covered by this node's proposer signature and by no
    /// other. The receipt exists once a block carries the op.
    pub fn submit_execution(
        &self,
        approval: [u8; 32],
        action: [u8; 32],
        artifact: [u8; 32],
    ) -> Result<(), ChainError> {
        self.queue_op(AttestOp::Execute {
            approval,
            action,
            artifact,
        })
    }

    fn queue_op(&self, op: AttestOp) -> Result<(), ChainError> {
        let mut inner = self.lock()?;
        if inner.emergency_halt {
            return Err(ChainError::EmergencyHalt);
        }
        let height = inner.state.height + 1;
        let mut trial = inner.state.clone();
        let mut none = None;
        for queued in &inner.attest_pool {
            trial.apply_op(queued, height, &mut none)?;
        }
        trial.apply_op(&op, height, &mut none)?;
        if inner.attest_pool.len() >= ATTEST_POOL_CAPACITY {
            return Err(ChainError::MempoolFull);
        }
        inner.attest_pool.push_back(op);
        Ok(())
    }

    pub fn attest_pool_len(&self) -> Result<usize, ChainError> {
        Ok(self.lock()?.attest_pool.len())
    }

    /// Root of the attestation registry at the tip. The header root covers
    /// it once the registry has a leaf.
    pub fn attest_root(&self) -> Result<[u8; 32], ChainError> {
        self.lock()?.state.attest().root()
    }

    pub fn attest_count(&self) -> Result<u64, ChainError> {
        Ok(self.lock()?.state.attest().count())
    }

    pub fn attest_policy_digest(&self) -> Result<[u8; 32], ChainError> {
        Ok(self.lock()?.state.attest().policy_digest())
    }

    /// Status of an attestation carried by a canonical block, with authority
    /// read at the tip height. Inclusion in a block is not finality; ask
    /// `finality` or `committed_height` for that.
    pub fn attest_status(&self, id: &[u8; 32]) -> Result<Option<AttestStatus>, ChainError> {
        let inner = self.lock()?;
        Ok(inner.state.attest().status(id, inner.state.height))
    }

    pub fn attest_receipt(&self, approval: &[u8; 32]) -> Result<Option<Receipt>, ChainError> {
        Ok(self.lock()?.state.attest().receipt(approval).cloned())
    }

    /// Proof, leaf and registry root for one registry leaf at the tip.
    pub fn attest_inclusion_proof(
        &self,
        leaf: u64,
    ) -> Result<(arkhe_verify_core::rbb::mmr::Proof, [u8; 32], [u8; 32]), ChainError> {
        self.lock()?.state.attest().inclusion_proof(leaf)
    }

    pub fn mempool_len(&self) -> Result<usize, ChainError> {
        Ok(self.lock()?.mempool.len())
    }

    pub fn balance(&self, account: &str) -> Result<u64, ChainError> {
        Ok(self.lock()?.state.balance(account))
    }

    pub fn supply(&self) -> Result<u64, ChainError> {
        self.lock()?.state.supply()
    }

    pub fn fork_count(&self) -> Result<usize, ChainError> {
        Ok(self.lock()?.forks.len())
    }

    pub fn height(&self) -> Result<u64, ChainError> {
        Ok(self.lock()?.state.height)
    }

    pub fn tip(&self) -> Result<[u8; 32], ChainError> {
        Ok(self.lock()?.state.tip)
    }

    pub fn mmr_root(&self) -> Result<[u8; 32], ChainError> {
        self.lock()?.state.mmr_root()
    }

    pub fn mmr_count(&self) -> Result<u64, ChainError> {
        Ok(self.lock()?.state.frontier.count)
    }

    pub fn finality(&self, height: u64) -> Result<Finality, ChainError> {
        let inner = self.lock()?;
        if !inner.by_height.contains_key(&height) {
            return Err(ChainError::UnknownBlock);
        }
        let depth = inner
            .state
            .height
            .checked_sub(height)
            .ok_or(ChainError::UnknownBlock)?;
        Ok(Finality { height, depth })
    }

    /// Store one verified local precommit. The signature must bind the round,
    /// a one-part header equal to the block hash, and [`CHAIN_ID`]. The tip
    /// does not move. `bft_commit` counts only the highest stored round.
    pub fn note_precommit(&self, vote: &Precommit) -> Result<(), ChainError> {
        self.store_precommit(vote, 4)
    }

    fn store_precommit(&self, vote: &Precommit, preimage: u8) -> Result<(), ChainError> {
        let Some(public) = self.validators.get(&vote.validator_id) else {
            return Err(ChainError::NotProposer);
        };
        let message = match preimage {
            1 => {
                if vote.round != 0 {
                    return Err(ChainError::BadProposerSignature);
                }
                historical_precommit_message(vote.height, &vote.block_hash)
            }
            2 => round_precommit_message(vote.height, vote.round, &vote.block_hash),
            3 => {
                if vote.parts != 1 || vote.part_hash != vote.block_hash {
                    return Err(ChainError::BadPartSet);
                }
                part_precommit_message(
                    vote.height,
                    vote.round,
                    &vote.block_hash,
                    vote.parts,
                    &vote.part_hash,
                )
            }
            4 => {
                if vote.parts != 1 || vote.part_hash != vote.block_hash {
                    return Err(ChainError::BadPartSet);
                }
                if vote.chain_id != CHAIN_ID {
                    return Err(ChainError::ChainId);
                }
                precommit_message(
                    vote.height,
                    vote.round,
                    &vote.block_hash,
                    vote.parts,
                    &vote.part_hash,
                    &vote.chain_id,
                )
            }
            _ => return Err(ChainError::BadProposerSignature),
        };
        if !public.verify(&message, &vote.signature) {
            return Err(ChainError::BadProposerSignature);
        }
        let path = self.store_path()?;
        let mut inner = self.lock()?;
        let canonical = inner
            .by_height
            .get(&vote.height)
            .copied()
            .ok_or(ChainError::UnknownBlock)?;
        if vote.block_hash != canonical {
            if inner.forks.contains(&vote.block_hash) {
                return Err(ChainError::Fork);
            }
            return Err(ChainError::UnknownBlock);
        }
        let key = (vote.height, vote.validator_id.clone());
        let previous = inner.precommits.get(&key).cloned();
        if let Some(stored) = &previous {
            if stored.block_hash != vote.block_hash {
                return Err(ChainError::Equivocation);
            }
            if vote.round < stored.round {
                return Err(ChainError::RoundRegression);
            }
            if vote.round == stored.round {
                return Ok(());
            }
        }
        // Keep the certificate that justified an already persisted commit.
        // Replacing one vote with a higher round could destroy that quorum.
        if vote.height <= inner.committed {
            return Ok(());
        }
        inner.precommits.insert(
            key.clone(),
            StoredPrecommit {
                round: vote.round,
                block_hash: vote.block_hash,
                signature: vote.signature,
                preimage,
            },
        );
        if let Some(path) = path.as_deref() {
            let written = encode_from(&inner.state, &inner, &inner.mempool)
                .and_then(|encoded| persist::write_atomic(path, &encoded));
            if let Err(error) = written {
                match previous {
                    Some(stored) => {
                        inner.precommits.insert(key, stored);
                    }
                    None => {
                        inner.precommits.remove(&key);
                    }
                }
                return Err(error);
            }
        }
        Ok(())
    }

    pub fn precommit_count(&self, height: u64) -> Result<usize, ChainError> {
        let inner = self.lock()?;
        if !inner.by_height.contains_key(&height) {
            return Err(ChainError::UnknownBlock);
        }
        Ok(inner
            .precommits
            .iter()
            .filter(|((stored_height, _), _)| *stored_height == height)
            .count())
    }

    /// Round stored for this validator at `height`. `Ok(None)` means no vote.
    pub fn precommit_round(
        &self,
        height: u64,
        validator_id: &str,
    ) -> Result<Option<u64>, ChainError> {
        let inner = self.lock()?;
        if !inner.by_height.contains_key(&height) {
            return Err(ChainError::UnknownBlock);
        }
        Ok(inner
            .precommits
            .get(&(height, validator_id.to_string()))
            .map(|stored| stored.round))
    }

    /// This node's stored v4 precommit at `height`. An older preimage is not returned.
    pub(crate) fn own_precommit(&self, height: u64) -> Result<Option<Precommit>, ChainError> {
        let inner = self.lock()?;
        if !inner.by_height.contains_key(&height) {
            return Err(ChainError::UnknownBlock);
        }
        let Some(stored) = inner.precommits.get(&(height, self.node_id.clone())) else {
            return Ok(None);
        };
        if stored.preimage != 4 {
            return Ok(None);
        }
        Ok(Some(Precommit {
            validator_id: self.node_id.clone(),
            height,
            round: stored.round,
            block_hash: stored.block_hash,
            parts: 1,
            part_hash: stored.block_hash,
            chain_id: CHAIN_ID.to_string(),
            signature: stored.signature,
        }))
    }

    /// Stored v4 precommits for `height`, one per validator. Older preimages
    /// are left out. This does not dial and does not change the tip.
    pub(crate) fn precommits_at(&self, height: u64) -> Result<Vec<Precommit>, ChainError> {
        let inner = self.lock()?;
        if !inner.by_height.contains_key(&height) {
            return Err(ChainError::UnknownBlock);
        }
        let mut votes = Vec::new();
        for ((stored_height, validator_id), stored) in &inner.precommits {
            if *stored_height != height || stored.preimage != 4 {
                continue;
            }
            votes.push(Precommit {
                validator_id: validator_id.clone(),
                height,
                round: stored.round,
                block_hash: stored.block_hash,
                parts: 1,
                part_hash: stored.block_hash,
                chain_id: CHAIN_ID.to_string(),
                signature: stored.signature,
            });
        }
        Ok(votes)
    }

    /// Configure the bounded timeout before advancing to a higher consensus round
    /// when a height has not yet reached a commit quorum.
    pub fn set_round_timeout(&self, timeout: Duration) -> Result<(), ChainError> {
        let mut inner = self.lock()?;
        inner.round_timeout = timeout.max(Duration::from_millis(1));
        Ok(())
    }

    /// Return the current tracked consensus round for `height`.
    pub fn current_round(&self, height: u64) -> Result<u64, ChainError> {
        let inner = self.lock()?;
        Ok(inner
            .round_tracker
            .get(&height)
            .map(|state| state.current_round)
            .unwrap_or(0))
    }

    /// Deterministically determine the next consensus round to attest at `height`.
    /// Catches up to any higher observed peer round, and advances by one round
    /// once the bounded round timeout elapses after this validator has already
    /// signed the current round without reaching finality.
    pub(crate) fn next_attest_round(&self, height: u64) -> Result<u64, ChainError> {
        let mut inner = self.lock()?;
        let canonical = inner
            .by_height
            .get(&height)
            .copied()
            .ok_or(ChainError::UnknownBlock)?;
        let max_observed = inner
            .precommits
            .iter()
            .filter_map(|((stored_height, _), stored)| {
                if *stored_height == height && stored.block_hash == canonical {
                    Some(stored.round)
                } else {
                    None
                }
            })
            .max()
            .unwrap_or(0);
        let own_round = inner
            .precommits
            .get(&(height, self.node_id.clone()))
            .map(|stored| stored.round);
        let committed = inner.committed;
        let timeout = inner.round_timeout;
        let now = Instant::now();
        let state = inner.round_tracker.entry(height).or_insert(RoundState {
            current_round: max_observed,
            round_started_at: now,
        });
        if max_observed > state.current_round {
            state.current_round = max_observed.min(u64::from(u32::MAX));
            state.round_started_at = now;
        } else if height > committed
            && own_round == Some(state.current_round)
            && now.duration_since(state.round_started_at) >= timeout
        {
            state.current_round = state
                .current_round
                .saturating_add(1)
                .min(u64::from(u32::MAX));
            state.round_started_at = now;
        }
        Ok(state.current_round)
    }

    /// Sign the active consensus round for the next uncommitted height, when that
    /// block exists. The signature uses this node's proposer key. A missing block
    /// leaves the committed height unchanged. This does not dial and does not
    /// change the tip.
    pub fn attest_own_next(&self) -> Result<u64, ChainError> {
        let height = self.committed_height()?.saturating_add(1);
        let round = match self.next_attest_round(height) {
            Ok(round) => round,
            Err(ChainError::UnknownBlock) => return self.committed_height(),
            Err(error) => return Err(error),
        };
        self.attest_own_round(round)
    }

    /// Sign `round` for the next uncommitted height, allowing view-change recovery
    /// from round-0 splits via [`ViewChangeDriver`].
    pub fn attest_own_round(&self, round: u64) -> Result<u64, ChainError> {
        let height = self.committed_height()?.saturating_add(1);
        let hash = match self.block_hash_at(height) {
            Ok(hash) => hash,
            Err(ChainError::UnknownBlock) => return self.committed_height(),
            Err(error) => return Err(error),
        };
        let mut vote = Precommit {
            validator_id: self.node_id.clone(),
            height,
            round,
            parts: 1,
            part_hash: hash,
            chain_id: CHAIN_ID.to_string(),
            block_hash: hash,
            signature: [0u8; 64],
        };
        let signature = self.signer.sign(&precommit_message(
            vote.height,
            vote.round,
            &vote.block_hash,
            vote.parts,
            &vote.part_hash,
            &vote.chain_id,
        ));
        vote.signature = signature
            .as_slice()
            .try_into()
            .map_err(|_| ChainError::BadProposerSignature)?;
        self.note_precommit(&vote)?;
        let _ = self.bft_commit(height);
        self.committed_height()
    }

    /// Build a canonical [`ValidatorSet`] for `epoch` from this node's configured validators.
    pub fn validator_set(&self, epoch: u64) -> Result<ValidatorSet, ConsensusCoreError> {
        let total = self.validators.len();
        let byzantine = total.saturating_sub(1) / 3;
        let entries = self
            .validators
            .iter()
            .map(|(id, pk)| (id.clone(), pk.to_bytes()));
        ValidatorSet::from_raw_keys(CHAIN_ID, epoch, entries, byzantine)
    }

    /// Verify a canonical [`QuorumCertificate`] against this node's configured validator set.
    pub fn verify_quorum_certificate(
        &self,
        cert: &QuorumCertificate,
        epoch: u64,
    ) -> Result<(), ConsensusCoreError> {
        let vs = self.validator_set(epoch)?;
        cert.verify(&vs)
    }

    /// Highest height whose canonical hash has been accepted by `bft_commit`.
    /// Zero means no height has been committed. This does not change the tip.
    pub fn committed_height(&self) -> Result<u64, ChainError> {
        Ok(self.lock()?.committed)
    }

    /// Accept the next uncommitted height when a round-keyed verified verdict
    /// (`arkhe-consensus-core::bft_commit`) exceeds two thirds of the configured
    /// validators on the canonical hash, while preserving backward-compatible
    /// decoding for historical pre-v4 precommit records.
    pub fn bft_commit(&self, height: u64) -> Result<(), ChainError> {
        let path = self.store_path()?;
        let (canonical, has_legacy_preimage, legacy_quorum) = {
            let inner = self.lock()?;
            let canonical = inner
                .by_height
                .get(&height)
                .copied()
                .ok_or(ChainError::UnknownBlock)?;
            let mut has_legacy = false;
            let mut legacy_rounds = Vec::new();
            for ((stored_height, _), stored) in &inner.precommits {
                if *stored_height == height && stored.block_hash == canonical {
                    if stored.preimage < 4 {
                        has_legacy = true;
                    }
                    legacy_rounds.push(stored.round);
                }
            }
            let legacy_ok = if has_legacy {
                if let Some(top) = legacy_rounds.iter().copied().max() {
                    let votes = legacy_rounds.iter().filter(|r| **r == top).count();
                    let validators = self.validators.len();
                    validators > 0 && votes.saturating_mul(3) > validators.saturating_mul(2)
                } else {
                    false
                }
            } else {
                false
            };
            (canonical, has_legacy, legacy_ok)
        };

        let verdict = self.canonical_commit_verdict(height)?;
        match verdict {
            CommitVerdict::Commit { block_id, .. } if block_id == canonical => {}
            CommitVerdict::Equivocation { .. } => return Err(ChainError::Equivocation),
            CommitVerdict::InvalidVote { .. } if !has_legacy_preimage => {
                return Err(ChainError::BadProposerSignature);
            }
            _ => {
                if !legacy_quorum {
                    return Err(ChainError::QuorumAbsent);
                }
            }
        }

        let mut inner = self.lock()?;
        if height <= inner.committed {
            return Ok(());
        }
        if height != inner.committed.saturating_add(1) {
            return Err(ChainError::CommitGap);
        }
        let previous = inner.committed;
        inner.committed = height;
        inner.round_tracker.remove(&height);
        if let Some(path) = path.as_deref() {
            let written = encode_from(&inner.state, &inner, &inner.mempool)
                .and_then(|encoded| persist::write_atomic(path, &encoded));
            if let Err(error) = written {
                inner.committed = previous;
                return Err(error);
            }
        }
        Ok(())
    }

    /// Derive a C2 [`CommitVerdict`] from stored v4 precommits through
    /// [`CanonicalVote`] aggregation. Does not move the tip or invoke live commit persistence.
    pub fn canonical_commit_verdict(&self, height: u64) -> Result<CommitVerdict, ChainError> {
        let inner = self.lock()?;
        let canonical = inner
            .by_height
            .get(&height)
            .copied()
            .ok_or(ChainError::UnknownBlock)?;
        let mut precommits = Vec::new();
        for ((stored_height, validator_id), stored) in &inner.precommits {
            if *stored_height != height || stored.preimage != 4 || stored.block_hash != canonical {
                continue;
            }
            precommits.push(Precommit {
                validator_id: validator_id.clone(),
                height,
                round: stored.round,
                block_hash: stored.block_hash,
                parts: 1,
                part_hash: stored.block_hash,
                chain_id: CHAIN_ID.to_string(),
                signature: stored.signature,
            });
        }
        let validator_power = self.validators.keys().map(|id| (id.clone(), 1)).collect();
        let validator_keys: std::collections::HashMap<_, _> = self
            .validators
            .iter()
            .map(|(id, key)| (id.clone(), key.clone()))
            .collect();
        Ok(commit_verdict_from_precommits(
            height,
            canonical,
            &precommits,
            &validator_power,
            &validator_keys,
        ))
    }

    pub fn encoded_block(&self, hash: &[u8; 32]) -> Result<Option<Vec<u8>>, ChainError> {
        Ok(self.lock()?.blocks.get(hash).cloned())
    }

    /// Canonical successor of `parent`. The all-zero parent is the genesis tip,
    /// whose successor is block 1. A parent outside this chain has no child.
    pub fn canonical_child(&self, parent: &[u8; 32]) -> Result<Option<Vec<u8>>, ChainError> {
        let inner = self.lock()?;
        let next_height = if *parent == [0u8; 32] {
            1
        } else {
            match inner.by_height.iter().find(|(_, hash)| *hash == parent) {
                Some((height, _)) => height.checked_add(1).ok_or(ChainError::Overflow)?,
                None => return Ok(None),
            }
        };
        let Some(hash) = inner.by_height.get(&next_height).copied() else {
            return Ok(None);
        };
        let bytes = inner
            .blocks
            .get(&hash)
            .ok_or(ChainError::UnknownBlock)?
            .clone();
        if decode_block(&bytes)?.header.parent_hash != *parent {
            return Err(ChainError::ParentMismatch);
        }
        Ok(Some(bytes))
    }

    pub fn block_hash_at(&self, height: u64) -> Result<[u8; 32], ChainError> {
        self.lock()?
            .by_height
            .get(&height)
            .copied()
            .ok_or(ChainError::UnknownBlock)
    }

    pub fn header_at(&self, height: u64) -> Result<BlockHeader, ChainError> {
        let inner = self.lock()?;
        let hash = inner
            .by_height
            .get(&height)
            .copied()
            .ok_or(ChainError::UnknownBlock)?;
        let bytes = inner.blocks.get(&hash).ok_or(ChainError::UnknownBlock)?;
        Ok(decode_block(bytes)?.header)
    }

    /// Cite one Ethereum execution block from a sealed Arkhe block.
    ///
    /// The execution number and hash are taken from the caller. This method
    /// does not dial Ethereum and does not settle. `settled` is false. One
    /// height keeps one citation. A second execution number or hash at that
    /// height, or a number that does not advance with height, is
    /// [`ChainError::EthereumConflict`]. A zero execution number or an
    /// all-zero execution hash is [`ChainError::EthereumHeader`].
    pub fn cite_ethereum_execution(
        &self,
        height: u64,
        execution: EthereumExecutionId,
    ) -> Result<EthereumLink, ChainError> {
        self.cite_ethereum_execution_inner(height, execution, None)
    }

    /// Cite an Ethereum execution block together with a finalized light-client header and
    /// `eth_getProof` Merkle-Patricia storage proof of the sealed block's `state_root`,
    /// verified against a pinned [`BeaconTrustAnchor`].
    /// Sets `settled: true` and persists the proof digest only when verification succeeds.
    pub fn cite_ethereum_execution_with_proof(
        &self,
        height: u64,
        execution: EthereumExecutionId,
        proof: &EthereumSettlementProof,
        trust_anchor: &BeaconTrustAnchor,
    ) -> Result<EthereumLink, ChainError> {
        self.cite_ethereum_execution_inner(height, execution, Some((proof, trust_anchor)))
    }

    fn cite_ethereum_execution_inner(
        &self,
        height: u64,
        execution: EthereumExecutionId,
        proof: Option<(&EthereumSettlementProof, &BeaconTrustAnchor)>,
    ) -> Result<EthereumLink, ChainError> {
        if execution.number == 0 || execution.hash == [0u8; 32] {
            return Err(ChainError::EthereumHeader);
        }
        let path = self.store_path()?;
        let mut inner = self.lock()?;
        let arkhe_block_hash = inner
            .by_height
            .get(&height)
            .copied()
            .ok_or(ChainError::UnknownBlock)?;
        let bytes = inner
            .blocks
            .get(&arkhe_block_hash)
            .ok_or(ChainError::UnknownBlock)?;
        let header = decode_block(bytes)?.header;
        if header.block_number != height {
            return Err(ChainError::StateMismatch);
        }
        let verified_digest = match proof {
            Some((p, anchor)) => Some(p.verify(execution, &header.state_root, anchor)?),
            None => None,
        };
        if let Some(stored) = inner.ethereum_links.get(&height).copied() {
            if stored.execution != execution {
                return Err(ChainError::EthereumConflict);
            }
            if let Some(digest) = verified_digest {
                if stored
                    .proof_digest
                    .is_some_and(|existing| existing != digest)
                {
                    return Err(ChainError::EthereumConflict);
                }
                if stored.proof_digest.is_none() {
                    let prev = stored;
                    if let Some(entry) = inner.ethereum_links.get_mut(&height) {
                        entry.proof_digest = Some(digest);
                    }
                    if let Some(path) = path.as_deref() {
                        let written = encode_from(&inner.state, &inner, &inner.mempool)
                            .and_then(|encoded| persist::write_atomic(path, &encoded));
                        if let Err(error) = written {
                            inner.ethereum_links.insert(height, prev);
                            return Err(error);
                        }
                    }
                }
                return Ok(ethereum_link_with_proof(
                    &header,
                    arkhe_block_hash,
                    execution,
                    Some(digest),
                ));
            }
            return Ok(ethereum_link_with_proof(
                &header,
                arkhe_block_hash,
                execution,
                stored.proof_digest,
            ));
        }
        if inner.ethereum_links.values().any(|stored| {
            stored.execution.number == execution.number || stored.execution.hash == execution.hash
        }) || inner.ethereum_links.iter().any(|(stored_height, stored)| {
            (*stored_height < height && stored.execution.number >= execution.number)
                || (*stored_height > height && stored.execution.number <= execution.number)
        }) {
            return Err(ChainError::EthereumConflict);
        }
        let stored_entry = persist::StoredEthereumLink {
            execution,
            proof_digest: verified_digest,
        };
        inner.ethereum_links.insert(height, stored_entry);
        if let Some(path) = path.as_deref() {
            let written = encode_from(&inner.state, &inner, &inner.mempool)
                .and_then(|encoded| persist::write_atomic(path, &encoded));
            if let Err(error) = written {
                inner.ethereum_links.remove(&height);
                return Err(error);
            }
        }
        Ok(ethereum_link_with_proof(
            &header,
            arkhe_block_hash,
            execution,
            verified_digest,
        ))
    }

    /// Ask an execution client whether the stored citation names that block, and when a
    /// finalized light-client header + `eth_getProof` storage proof is available, verify it
    /// against the pinned [`BeaconTrustAnchor`] and the sealed block's `state_root`, then
    /// persist the proof digest (`settled: true`). Fails closed if a proof is returned without
    /// a pinned `trust_anchor`.
    pub fn confirm_ethereum_execution<R: ExecutionRpc>(
        &self,
        height: u64,
        rpc: &R,
        trust_anchor: Option<&BeaconTrustAnchor>,
    ) -> Result<EthereumLink, ChainError> {
        let Some(mut link) = self.ethereum_citation(height)? else {
            return Err(ChainError::UnknownBlock);
        };
        let reported = rpc.execution_hash(link.execution_number)?;
        if reported == [0u8; 32] {
            return Err(ChainError::EthereumHeader);
        }
        if reported != link.execution_hash {
            return Err(ChainError::EthereumConflict);
        }
        if let Some(proof) = rpc.settlement_proof(&link)? {
            let anchor = trust_anchor.ok_or(ChainError::EthereumProof("missing_trust_anchor"))?;
            let execution = EthereumExecutionId {
                number: link.execution_number,
                hash: link.execution_hash,
            };
            let digest = proof.verify(execution, &link.state_root, anchor)?;
            let path = self.store_path()?;
            let mut inner = self.lock()?;
            let prev = *inner
                .ethereum_links
                .get(&height)
                .ok_or(ChainError::UnknownBlock)?;
            if prev.proof_digest.is_some_and(|existing| existing != digest) {
                return Err(ChainError::EthereumConflict);
            }
            if let Some(entry) = inner.ethereum_links.get_mut(&height) {
                entry.proof_digest = Some(digest);
            }
            if let Some(path) = path.as_deref() {
                let written = encode_from(&inner.state, &inner, &inner.mempool)
                    .and_then(|encoded| persist::write_atomic(path, &encoded));
                if let Err(error) = written {
                    inner.ethereum_links.insert(height, prev);
                    return Err(error);
                }
            }
            link.proof_digest = Some(digest);
            link.settled = true;
            link.confirmed = true;
            return Ok(link);
        }
        link.confirmed = true;
        link.settled = link.attestation_digest.is_some();
        Ok(link)
    }

    /// Verifica offline uma `AnchorAttestation` emitida pelo `arkhe-anchor-gateway`
    /// para a citação Ethereum em `height`, valida o hash do bloco finalizado e o
    /// resumo da prova de armazenamento/estado, persiste o resumo da atestação no
    /// snapshot e retorna o vínculo com `settled: true`.
    pub fn settle_ethereum_execution(
        &self,
        height: u64,
        attestation: &AnchorAttestation,
        trust: &AnchorTrustPolicy,
    ) -> Result<EthereumLink, ChainError> {
        attestation
            .verify(trust)
            .map_err(|_| ChainError::AnchorAttestation("unverified"))?;
        if attestation.chain != AnchorChain::Ethereum {
            return Err(ChainError::AnchorAttestation("chain_mismatch"));
        }
        let path = self.store_path()?;
        let mut inner = self.lock()?;
        let stored = inner
            .ethereum_links
            .get(&height)
            .copied()
            .ok_or(ChainError::UnknownBlock)?;
        let arkhe_block_hash = inner
            .by_height
            .get(&height)
            .copied()
            .ok_or(ChainError::UnknownBlock)?;
        let bytes = inner
            .blocks
            .get(&arkhe_block_hash)
            .ok_or(ChainError::UnknownBlock)?;
        let header = decode_block(bytes)?.header;
        let mut link = ethereum_link_with_proof(
            &header,
            arkhe_block_hash,
            stored.execution,
            stored.proof_digest,
        );

        let att_block_hash = attestation
            .finalized_block_hash
            .strip_prefix("0x")
            .unwrap_or(&attestation.finalized_block_hash);
        if attestation.finalized_block_height != link.execution_number
            || !att_block_hash.eq_ignore_ascii_case(&hex::encode(link.execution_hash))
        {
            return Err(ChainError::EthereumConflict);
        }

        let att_payload = attestation
            .payload_digest
            .strip_prefix("0x")
            .unwrap_or(&attestation.payload_digest);
        let matches_commitment = att_payload.eq_ignore_ascii_case(&hex::encode(link.commitment));
        let matches_state_root = att_payload.eq_ignore_ascii_case(&hex::encode(link.state_root));
        if !matches_commitment && !matches_state_root {
            return Err(ChainError::AnchorAttestation("payload_mismatch"));
        }

        let digest = attestation.attestation_digest();
        let previous = inner.ethereum_attestations.insert(height, digest);
        if let Some(path) = path.as_deref() {
            let written = encode_from(&inner.state, &inner, &inner.mempool)
                .and_then(|encoded| persist::write_atomic(path, &encoded));
            if let Err(error) = written {
                if let Some(old) = previous {
                    inner.ethereum_attestations.insert(height, old);
                } else {
                    inner.ethereum_attestations.remove(&height);
                }
                return Err(error);
            }
        }
        link.confirmed = true;
        link.settled = true;
        link.attestation_digest = Some(digest);
        Ok(link)
    }

    /// Stored citation for `height`. `None` means this chain has not cited one.
    /// When a verified `AnchorAttestation` digest was persisted, `settled` and
    /// `confirmed` survive reload.
    pub fn ethereum_citation(&self, height: u64) -> Result<Option<EthereumLink>, ChainError> {
        let inner = self.lock()?;
        let Some(stored) = inner.ethereum_links.get(&height).copied() else {
            return Ok(None);
        };
        let arkhe_block_hash = inner
            .by_height
            .get(&height)
            .copied()
            .ok_or(ChainError::UnknownBlock)?;
        let bytes = inner
            .blocks
            .get(&arkhe_block_hash)
            .ok_or(ChainError::UnknownBlock)?;
        let header = decode_block(bytes)?.header;
        let mut link = ethereum_link_with_proof(
            &header,
            arkhe_block_hash,
            stored.execution,
            stored.proof_digest,
        );
        if let Some(digest) = inner.ethereum_attestations.get(&height).copied() {
            link.settled = true;
            link.confirmed = true;
            link.attestation_digest = Some(digest);
        }
        Ok(Some(link))
    }

    /// Seal a block from the mempool and the attestation pool. The block
    /// extends this node's tip by one. The timestamp must be nonzero and later
    /// than the parent header. A transaction or op that fails while the block
    /// is built is left out of the block and reported in `rejected`. Balances
    /// and the registry change only for what is inside the sealed block. A
    /// block may carry ops and no transaction.
    pub fn propose_and_seal_block(&self, timestamp: u64) -> Result<Proposal, ChainError> {
        if !self.validators.contains_key(&self.node_id) {
            return Err(ChainError::NotProposer);
        }
        let path = self.store_path()?;
        let mut inner = self.lock()?;
        if inner.emergency_halt {
            return Err(ChainError::EmergencyHalt);
        }
        accept_timestamp(&inner, timestamp)?;
        if inner.mempool.is_empty() && inner.attest_pool.is_empty() {
            return Err(ChainError::MempoolEmpty);
        }
        let saved_mempool = inner.mempool.clone();
        let saved_pool = inner.attest_pool.clone();
        let mut batch = Vec::new();
        while batch.len() < MAX_TX_PER_BLOCK {
            match inner.mempool.pop_front() {
                Some(tx) => batch.push(tx),
                None => break,
            }
        }
        let mut working = inner.state.clone();
        let mut accepted = Vec::new();
        let mut rejected = Vec::new();
        for tx in batch {
            match working.apply_tx(&tx) {
                Ok(()) => accepted.push(tx),
                Err(error) => rejected.push(error),
            }
        }
        let mut ops = Vec::new();
        let block_rotation = if working.attest().count() >= ATTEST_MAX_RECORDS as u64
            && inner
                .attest_pool
                .iter()
                .any(|op| matches!(op, AttestOp::Admit(_) | AttestOp::Execute { .. }))
        {
            Some(crate::attest::build_rotation_proof(working.attest())?)
        } else {
            None
        };
        let mut proof_slot = block_rotation.as_deref();
        while ops.len() < ATTEST_MAX_OPS_PER_BLOCK {
            let Some(op) = inner.attest_pool.pop_front() else {
                break;
            };
            match working.apply_op(&op, working.height + 1, &mut proof_slot) {
                Ok(()) => ops.push(op),
                Err(error) => rejected.push(error),
            }
        }
        if accepted.is_empty() && ops.is_empty() {
            return Ok(Proposal {
                block: None,
                rejected,
            });
        }
        let header = BlockHeader {
            block_number: working.height + 1,
            parent_hash: working.tip,
            state_root: working.state_commitment()?,
            mmr_count: working.frontier.count,
            timestamp,
            proposer: self.node_id.clone(),
            proposer_signature: [0u8; 64],
        };
        let mut block = Block {
            header,
            transactions: accepted,
            attestations: ops,
            rotation_proof: block_rotation,
        };
        sign_block(&mut block, &self.signer)?;
        let bytes = encode_block(&block);
        let hash = tx::block_hash(&bytes);
        working.height += 1;
        working.tip = hash;
        if let Err(error) = commit_extension(path.as_deref(), &mut inner, working, hash, bytes) {
            inner.mempool = saved_mempool;
            inner.attest_pool = saved_pool;
            return Err(error);
        }
        Ok(Proposal {
            block: Some(block),
            rejected,
        })
    }

    /// Adopt `bytes` only when it extends the current tip by one height and
    /// every transaction replays to the header root.
    pub fn import_block(&self, bytes: &[u8]) -> Result<[u8; 32], ChainError> {
        let started = std::time::Instant::now();
        let result = self.import_block_inner(bytes);
        let (height, tx_count) = decode_block(bytes)
            .map(|block| (block.header.block_number, block.transactions.len() as u64))
            .unwrap_or((0, 0));
        let record = ReplayRecord {
            height,
            tx_count,
            elapsed_ns: u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX),
            adopted: result.is_ok(),
            error: result.as_ref().err().map(ToString::to_string),
        };
        if let Ok(mut inner) = self.lock() {
            inner.last_replay = Some(record);
        }
        result
    }

    fn import_block_inner(&self, bytes: &[u8]) -> Result<[u8; 32], ChainError> {
        if bytes.len() > 2 * 1024 * 1024 {
            return Err(ChainError::Malformed);
        }
        let block = decode_block(bytes)?;
        if encode_block(&block) != bytes {
            return Err(ChainError::Malformed);
        }
        let Some(public) = self.validators.get(&block.header.proposer) else {
            return Err(ChainError::NotProposer);
        };
        let message = codec::proposer_message(&block);
        if !public.verify(&message, &block.header.proposer_signature) {
            return Err(ChainError::BadProposerSignature);
        }
        let hash = tx::block_hash(bytes);
        let path = self.store_path()?;
        let mut inner = self.lock()?;
        if inner.emergency_halt {
            return Err(ChainError::EmergencyHalt);
        }
        if let Some(existing_hash) = inner.by_height.get(&block.header.block_number).copied() {
            if existing_hash != hash {
                let stored = inner
                    .blocks
                    .get(&existing_hash)
                    .ok_or(ChainError::UnknownBlock)?;
                let stored = decode_block(stored)?;
                if stored.header.proposer == block.header.proposer {
                    return Err(ChainError::Equivocation);
                }
                if stored.header.parent_hash == block.header.parent_hash {
                    let parent_height = block
                        .header
                        .block_number
                        .checked_sub(1)
                        .ok_or(ChainError::ParentMismatch)?;
                    reject_sibling(&inner, &block, parent_height)?;
                    if !inner.forks.contains(&hash) {
                        inner.forks.push(hash);
                        inner.fork_blocks.push(bytes.to_vec());
                        if let Some(path) = path.as_deref() {
                            let written = encode_from(&inner.state, &inner, &inner.mempool)
                                .and_then(|encoded| persist::write_atomic(path, &encoded));
                            if let Err(error) = written {
                                inner.forks.pop();
                                inner.fork_blocks.pop();
                                return Err(error);
                            }
                        }
                    }
                    return Err(ChainError::Fork);
                }
            }
        }
        if block.header.parent_hash != inner.state.tip
            || block.header.block_number != inner.state.height + 1
        {
            return Err(ChainError::ParentMismatch);
        }
        accept_timestamp(&inner, block.header.timestamp)?;
        let mut working = inner.state.clone();
        for tx in &block.transactions {
            working.apply_tx(tx)?;
        }
        let mut rotation = block.rotation_proof.as_deref();
        for op in &block.attestations {
            working.apply_op(op, block.header.block_number, &mut rotation)?;
        }
        if working.state_commitment()? != block.header.state_root
            || working.frontier.count != block.header.mmr_count
        {
            return Err(ChainError::StateMismatch);
        }
        working.height = block.header.block_number;
        working.tip = hash;
        commit_extension(path.as_deref(), &mut inner, working, hash, bytes.to_vec())?;
        Ok(hash)
    }

    /// Configura a ponte EVM de liquidação direta (`HttpSettlementRpc`) neste nó em estilo builder.
    pub fn with_settlement_bridge(self, config: SettlementBridgeConfig) -> Self {
        if let Ok(mut slot) = self.settlement_bridge.lock() {
            *slot = Some(config);
        }
        self
    }

    /// Atualiza ou limpa a configuração da ponte EVM de liquidação direta (`HttpSettlementRpc`) neste nó.
    pub fn set_settlement_bridge(
        &self,
        config: Option<SettlementBridgeConfig>,
    ) -> Result<(), ChainError> {
        let mut slot = self
            .settlement_bridge
            .lock()
            .map_err(|_| ChainError::LockPoisoned)?;
        *slot = config;
        Ok(())
    }

    /// Retorna a configuração atual da ponte EVM de liquidação direta, se houver.
    pub fn settlement_bridge(&self) -> Result<Option<SettlementBridgeConfig>, ChainError> {
        Ok(self
            .settlement_bridge
            .lock()
            .map_err(|_| ChainError::LockPoisoned)?
            .clone())
    }

    /// Configura o pipeline de liquidação EVM (`EvmStaticCallGroth16Verifier` + `GatewaySettlementRpc`)
    /// para este nó. Chaves de assinatura EVM e atestação TEE permanecem isoladas no `arkhe-anchor-gateway`.
    pub fn configure_settlement(&self, config: SettlementConfig) -> Result<(), ChainError> {
        self.lock()?.settlement = Some(config);
        Ok(())
    }

    fn record_unsettled_hold(&self, journal: &ProofJournal) -> Result<(), ChainError> {
        let hold = hold_for_absent_verifier(journal)?;
        let mut inner = self.lock()?;
        let replace = inner
            .contingency
            .as_ref()
            .map(|current| !current.settled)
            .unwrap_or(true);
        if replace {
            inner.contingency = Some(hold);
        }
        Ok(())
    }

    /// Vincula um journal de Fase 0 a um cabeçalho selado, verifica a prova Groth16
    /// via [`EvmStaticCallGroth16Verifier`] (`eth_call`) e submete a liquidação em
    /// `ArkheValidityBridge.sol` via [`HttpSettlementRpc`] (quando configurado com
    /// [`SettlementBridgeConfig`]) ou via [`GatewaySettlementRpc`] (quando configurado
    /// com [`SettlementConfig`]).
    ///
    /// Falha fechado com [`ChainError::VerifierAbsent`] ou [`ChainError::RpcAbsent`]
    /// quando a ponte não está configurada, registrando uma retenção
    /// [`SettlementContingency`] não liquidada sem inventar recibo.
    pub fn submit_proof_and_bridge_assets(&self, proof: &[u8]) -> Result<[u8; 32], ChainError> {
        if let Some(config) = self.settlement_bridge()? {
            let journal = read_journal(proof)?;
            let header = self.header_at(journal.target_block_number)?;
            if header.state_root != journal.claimed_root
                || header.parent_hash != journal.parent_hash
            {
                return Err(ChainError::ProofRejected);
            }
            if let Err(error) = config.validate() {
                if matches!(
                    error,
                    ChainError::VerifierAbsent
                        | ChainError::RpcAbsent
                        | ChainError::RpcAuth
                        | ChainError::RpcTimeout
                        | ChainError::RpcUnavailable
                        | ChainError::GatewayAuth
                ) {
                    self.record_unsettled_hold(&journal)?;
                }
                return Err(error);
            }
            let bridge = ValidityBridge {
                evm_bridge_address: Some(config.bridge_address),
            };
            let mut block_input = [0u8; 32];
            block_input[24..32].copy_from_slice(&journal.target_block_number.to_be_bytes());
            let verifier =
                EvmStaticCallGroth16Verifier::new(&config.rpc_url, config.verifier_address)
                    .with_timeout(config.timeout)
                    .with_auth(config.auth.clone())
                    .with_second_public_input(block_input);
            let rpc = HttpSettlementRpc::new(config);
            return self.relay_settlement(proof, &bridge, &verifier, &rpc);
        }

        let configured = self.lock()?.settlement.clone();
        match configured {
            Some(cfg) => {
                let bridge = ValidityBridge {
                    evm_bridge_address: Some(cfg.bridge_address),
                };
                let verifier =
                    EvmStaticCallGroth16Verifier::new(cfg.verifier_rpc_url, cfg.verifier_address);
                let rpc = GatewaySettlementRpc::new(cfg.gateway);
                self.relay_settlement(proof, &bridge, &verifier, &rpc)
            }
            None => {
                let bridge = ValidityBridge {
                    evm_bridge_address: None,
                };
                let verifier = EvmStaticCallGroth16Verifier::new("", [0u8; 20]);
                let rpc = GatewaySettlementRpc::new(GatewaySettlementConfig {
                    endpoint: String::new(),
                    bearer_token: String::new(),
                });
                self.relay_settlement(proof, &bridge, &verifier, &rpc)
            }
        }
    }

    /// Record a settlement hold when the journal matches a sealed block and
    /// the Groth16 verifier is absent. A rejected proof does not open a hold.
    pub fn open_settlement_contingency(
        &self,
        proof: &[u8],
    ) -> Result<SettlementContingency, ChainError> {
        let journal = read_journal(proof)?;
        match self.submit_proof_and_bridge_assets(proof) {
            Err(ChainError::VerifierAbsent) => {}
            Err(error) => return Err(error),
            Ok(_) => return Err(ChainError::VerifierAbsent),
        }
        let hold = hold_for_absent_verifier(&journal)?;
        self.lock()?.contingency = Some(hold.clone());
        Ok(hold)
    }

    pub fn settlement_contingency(&self) -> Result<Option<SettlementContingency>, ChainError> {
        Ok(self.lock()?.contingency.clone())
    }

    /// Ask a transport to settle a bound journal. A receipt is stored only
    /// when the verifier accepts the seal and the transport supplies the hash.
    pub fn relay_settlement<V: Groth16Verifier, R: SettlementRpc>(
        &self,
        proof: &[u8],
        bridge: &ValidityBridge,
        verifier: &V,
        rpc: &R,
    ) -> Result<[u8; 32], ChainError> {
        let journal = read_journal(proof)?;
        let header = self.header_at(journal.target_block_number)?;
        if header.state_root != journal.claimed_root || header.parent_hash != journal.parent_hash {
            return Err(ChainError::ProofRejected);
        }
        let selector: [u8; 4] = proof
            .get(..4)
            .ok_or(ChainError::ProofRejected)?
            .try_into()
            .map_err(|_| ChainError::ProofRejected)?;
        let seal = proof.get(76..336).ok_or(ChainError::ProofRejected)?;
        match bridge.submit_validity_proof(
            journal.target_block_number,
            &journal.claimed_root,
            selector,
            seal,
            verifier,
            rpc,
        ) {
            Ok(tx_hash) => {
                let mut hold = hold_for_absent_verifier(&journal)?;
                hold.settled = true;
                hold.receipt = Some(tx_hash);
                self.lock()?.contingency = Some(hold);
                Ok(tx_hash)
            }
            Err(error) => {
                if matches!(
                    error,
                    ChainError::VerifierAbsent
                        | ChainError::RpcAbsent
                        | ChainError::RpcAuth
                        | ChainError::RpcTimeout
                        | ChainError::RpcUnavailable
                        | ChainError::GatewayAuth
                ) {
                    self.record_unsettled_hold(&journal)?;
                }
                Err(error)
            }
        }
    }

    fn store_path(&self) -> Result<Option<std::path::PathBuf>, ChainError> {
        Ok(self
            .store
            .lock()
            .map_err(|_| ChainError::LockPoisoned)?
            .clone())
    }

    fn checkpoint_to(&self, path: &Path) -> Result<(), ChainError> {
        let inner = self.lock()?;
        let bytes = encode_from(&inner.state, &inner, &inner.mempool)?;
        drop(inner);
        persist::write_atomic(path, &bytes)
    }

    pub(crate) fn load_sync_resume(
        &self,
        remote_tip: [u8; 32],
    ) -> Result<Option<p2p::SyncResume>, ChainError> {
        Ok(self
            .lock()?
            .sync_resume
            .clone()
            .filter(|resume| resume.remote_tip == remote_tip))
    }

    pub(crate) fn store_sync_resume(&self, resume: p2p::SyncResume) -> Result<(), ChainError> {
        self.write_sync_resume(Some(resume))
    }

    pub(crate) fn clear_sync_resume(&self) -> Result<(), ChainError> {
        self.write_sync_resume(None)
    }

    fn write_sync_resume(&self, next: Option<p2p::SyncResume>) -> Result<(), ChainError> {
        let path = self.store_path()?;
        let mut inner = self.lock()?;
        let previous = inner.sync_resume.clone();
        inner.sync_resume = next;
        if let Some(path) = path.as_deref() {
            let written = encode_from(&inner.state, &inner, &inner.mempool)
                .and_then(|encoded| persist::write_atomic(path, &encoded));
            if let Err(error) = written {
                inner.sync_resume = previous;
                return Err(error);
            }
        }
        Ok(())
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Inner>, ChainError> {
        self.inner.lock().map_err(|_| ChainError::LockPoisoned)
    }
}

fn reject_sibling(inner: &Inner, block: &Block, parent_height: u64) -> Result<(), ChainError> {
    if block.header.timestamp == 0 {
        return Err(ChainError::BadTimestamp);
    }
    let mut trial = inner.state.restart()?;
    for height in 1..=parent_height {
        let hash = inner
            .by_height
            .get(&height)
            .copied()
            .ok_or(ChainError::UnknownBlock)?;
        let bytes = inner.blocks.get(&hash).ok_or(ChainError::UnknownBlock)?;
        let parent = decode_block(bytes)?;
        if parent.header.parent_hash != trial.tip || parent.header.block_number != trial.height + 1
        {
            return Err(ChainError::ParentMismatch);
        }
        for tx in &parent.transactions {
            trial.apply_tx(tx)?;
        }
        let mut parent_rotation = parent.rotation_proof.as_deref();
        for op in &parent.attestations {
            trial.apply_op(op, parent.header.block_number, &mut parent_rotation)?;
        }
        if height == parent_height && block.header.timestamp <= parent.header.timestamp {
            return Err(ChainError::BadTimestamp);
        }
        trial.height = parent.header.block_number;
        trial.tip = hash;
    }
    if trial.tip != block.header.parent_hash {
        return Err(ChainError::ParentMismatch);
    }
    for tx in &block.transactions {
        trial.apply_tx(tx)?;
    }
    let mut block_rotation = block.rotation_proof.as_deref();
    for op in &block.attestations {
        trial.apply_op(op, block.header.block_number, &mut block_rotation)?;
    }
    if trial.state_commitment()? != block.header.state_root
        || trial.frontier.count != block.header.mmr_count
    {
        return Err(ChainError::StateMismatch);
    }
    Ok(())
}

fn encode_from(
    state: &ChainState,
    inner: &Inner,
    mempool: &std::collections::VecDeque<Transaction>,
) -> Result<Vec<u8>, ChainError> {
    let sync = inner.sync_resume.as_ref().map(|resume| persist::SyncView {
        remote_tip: resume.remote_tip,
        cursor: resume.cursor,
        blocks: &resume.blocks,
    });
    persist::encode_snapshot(
        state,
        &inner.by_height,
        &inner.blocks,
        mempool,
        &inner.fork_blocks,
        &inner.precommits,
        &inner.ethereum_links,
        &inner.ethereum_attestations,
        sync.as_ref(),
        inner.committed,
        inner.genesis_hash,
    )
}

fn commit_extension(
    path: Option<&Path>,
    inner: &mut Inner,
    working: ChainState,
    hash: [u8; 32],
    bytes: Vec<u8>,
) -> Result<(), ChainError> {
    inner.blocks.insert(hash, bytes);
    inner.by_height.insert(working.height, hash);
    let mut mempool = inner.mempool.clone();
    retain_applicable(&working, &mut mempool);
    if let Some(path) = path {
        let written = encode_from(&working, inner, &mempool)
            .and_then(|encoded| persist::write_atomic(path, &encoded));
        if let Err(error) = written {
            inner.blocks.remove(&hash);
            inner.by_height.remove(&working.height);
            return Err(error);
        }
    }
    inner.mempool = mempool;
    let queued = std::mem::take(&mut inner.attest_pool);
    let mut trial = working.clone();
    let next = working.height + 1;
    let mut none = None;
    for op in queued {
        if trial.apply_op(&op, next, &mut none).is_ok() {
            inner.attest_pool.push_back(op);
        }
    }
    inner.state = working;
    Ok(())
}

fn retain_applicable(state: &ChainState, mempool: &mut VecDeque<Transaction>) {
    let queued = std::mem::take(mempool);
    let mut trial = state.clone();
    for tx in queued {
        if trial.apply_tx(&tx).is_ok() {
            mempool.push_back(tx);
        }
    }
}

fn accept_timestamp(inner: &Inner, timestamp: u64) -> Result<(), ChainError> {
    if timestamp == 0 {
        return Err(ChainError::BadTimestamp);
    }
    if inner.state.height == 0 {
        return Ok(());
    }
    let hash = inner
        .by_height
        .get(&inner.state.height)
        .copied()
        .ok_or(ChainError::UnknownBlock)?;
    let bytes = inner.blocks.get(&hash).ok_or(ChainError::UnknownBlock)?;
    let parent = decode_block(bytes)?.header.timestamp;
    if timestamp <= parent {
        return Err(ChainError::BadTimestamp);
    }
    Ok(())
}

pub(crate) fn peer_id_from_bytes(bytes: &[u8; 32]) -> Result<libp2p::PeerId, ChainError> {
    let public =
        ed25519::PublicKey::try_from_bytes(bytes).map_err(|_| ChainError::BadProposerKey)?;
    Ok(validator_peer_id(&public))
}

fn validator_peer_id(public: &ed25519::PublicKey) -> libp2p::PeerId {
    libp2p::identity::PublicKey::from(public.clone()).to_peer_id()
}

pub fn public_key(secret_key: &[u8; 32]) -> Result<[u8; 32], ChainError> {
    Ok(signer_from(secret_key)?.public().to_bytes())
}

pub fn sign_proposer(block: &mut Block, secret_key: &[u8; 32]) -> Result<(), ChainError> {
    sign_block(block, &signer_from(secret_key)?)
}

/// Signed preimage of a new precommit. The round, the one-part header, and
/// the chain id are bound. This is not a CometBFT `CanonicalVote`.
pub fn precommit_message(
    height: u64,
    round: u64,
    block_hash: &[u8; 32],
    parts: u32,
    part_hash: &[u8; 32],
    chain_id: &str,
) -> Vec<u8> {
    let mut message = b"AKG:CHAIN:PRECOMMIT:v4\0".to_vec();
    message.extend_from_slice(&height.to_be_bytes());
    message.extend_from_slice(&round.to_be_bytes());
    message.extend_from_slice(block_hash);
    message.extend_from_slice(&parts.to_be_bytes());
    message.extend_from_slice(part_hash);
    let id = chain_id.as_bytes();
    message.extend_from_slice(&(id.len() as u32).to_be_bytes());
    message.extend_from_slice(id);
    message
}

fn part_precommit_message(
    height: u64,
    round: u64,
    block_hash: &[u8; 32],
    parts: u32,
    part_hash: &[u8; 32],
) -> Vec<u8> {
    let mut message = b"AKG:CHAIN:PRECOMMIT:v3\0".to_vec();
    message.extend_from_slice(&height.to_be_bytes());
    message.extend_from_slice(&round.to_be_bytes());
    message.extend_from_slice(block_hash);
    message.extend_from_slice(&parts.to_be_bytes());
    message.extend_from_slice(part_hash);
    message
}

fn round_precommit_message(height: u64, round: u64, block_hash: &[u8; 32]) -> Vec<u8> {
    let mut message = b"AKG:CHAIN:PRECOMMIT:v2\0".to_vec();
    message.extend_from_slice(&height.to_be_bytes());
    message.extend_from_slice(&round.to_be_bytes());
    message.extend_from_slice(block_hash);
    message
}

/// Preimage of a precommit stored before rounds existed. It does not bind a
/// round. The node accepts it only while opening an `AKGCHNS5` or `AKGCHNS6`
/// file, and only as round 0.
pub fn historical_precommit_message(height: u64, block_hash: &[u8; 32]) -> Vec<u8> {
    let mut message = b"AKG:CHAIN:PRECOMMIT:v1\0".to_vec();
    message.extend_from_slice(&height.to_be_bytes());
    message.extend_from_slice(block_hash);
    message
}

pub fn sign_precommit(vote: &mut Precommit, secret_key: &[u8; 32]) -> Result<(), ChainError> {
    let signer = signer_from(secret_key)?;
    let signature = signer.sign(&precommit_message(
        vote.height,
        vote.round,
        &vote.block_hash,
        vote.parts,
        &vote.part_hash,
        &vote.chain_id,
    ));
    vote.signature = signature
        .as_slice()
        .try_into()
        .map_err(|_| ChainError::BadProposerSignature)?;
    Ok(())
}

/// Signs the preimage stored as version 3: height, round, block hash, and the
/// one-part header. [`ArkheNode::note_precommit`] does not accept this
/// signature. An `AKGCHNS7` file that marks the vote as version 3 still opens it.
pub fn sign_part_precommit(vote: &mut Precommit, secret_key: &[u8; 32]) -> Result<(), ChainError> {
    let signer = signer_from(secret_key)?;
    let signature = signer.sign(&part_precommit_message(
        vote.height,
        vote.round,
        &vote.block_hash,
        vote.parts,
        &vote.part_hash,
    ));
    vote.signature = signature
        .as_slice()
        .try_into()
        .map_err(|_| ChainError::BadProposerSignature)?;
    Ok(())
}

/// Signs the preimage stored as version 2: height, round, and block hash.
/// [`ArkheNode::note_precommit`] does not accept this signature. An
/// `AKGCHNS7` file that marks the vote as version 2 still opens it.
pub fn sign_round_precommit(vote: &mut Precommit, secret_key: &[u8; 32]) -> Result<(), ChainError> {
    let signer = signer_from(secret_key)?;
    let signature = signer.sign(&round_precommit_message(
        vote.height,
        vote.round,
        &vote.block_hash,
    ));
    vote.signature = signature
        .as_slice()
        .try_into()
        .map_err(|_| ChainError::BadProposerSignature)?;
    Ok(())
}

pub fn sign_historical_precommit(
    vote: &mut Precommit,
    secret_key: &[u8; 32],
) -> Result<(), ChainError> {
    if vote.round != 0 {
        return Err(ChainError::BadProposerSignature);
    }
    let signer = signer_from(secret_key)?;
    let signature = signer.sign(&historical_precommit_message(vote.height, &vote.block_hash));
    vote.signature = signature
        .as_slice()
        .try_into()
        .map_err(|_| ChainError::BadProposerSignature)?;
    Ok(())
}

pub fn sign_sender(tx: &mut Transaction, secret_key: &[u8; 32]) -> Result<(), ChainError> {
    let signer = signer_from(secret_key)?;
    let signature = signer.sign(&tx::sender_message(tx));
    tx.sender_signature = signature
        .as_slice()
        .try_into()
        .map_err(|_| ChainError::UnverifiedSignature)?;
    Ok(())
}

fn signer_from(secret_key: &[u8; 32]) -> Result<ed25519::Keypair, ChainError> {
    let mut bytes = *secret_key;
    let secret =
        ed25519::SecretKey::try_from_bytes(&mut bytes).map_err(|_| ChainError::BadProposerKey)?;
    Ok(ed25519::Keypair::from(secret))
}

fn sign_block(block: &mut Block, signer: &ed25519::Keypair) -> Result<(), ChainError> {
    let signature = signer.sign(&codec::proposer_message(block));
    block.header.proposer_signature = signature
        .as_slice()
        .try_into()
        .map_err(|_| ChainError::BadProposerSignature)?;
    Ok(())
}

pub(crate) struct ParsedAccounts {
    pub ed25519: BTreeMap<String, [u8; 32]>,
    pub mldsa: BTreeMap<String, [u8; MLDSA65_PK_LEN]>,
}

pub(crate) fn parse_accounts(accounts: Vec<Account>) -> Result<ParsedAccounts, ChainError> {
    let mut ed25519 = BTreeMap::new();
    let mut mldsa = BTreeMap::new();
    for account in accounts {
        if !tx::account_id(&account.id) {
            return Err(ChainError::BadAccount);
        }
        ed25519::PublicKey::try_from_bytes(&account.public_key)
            .map_err(|_| ChainError::UnverifiedSignature)?;
        if let Some(public) = account.mldsa_public_key {
            tx::decode_mldsa_public(&public)?;
            if mldsa.insert(account.id.clone(), public).is_some() {
                return Err(ChainError::BadAccount);
            }
        }
        if ed25519.insert(account.id, account.public_key).is_some() {
            return Err(ChainError::BadAccount);
        }
    }
    Ok(ParsedAccounts { ed25519, mldsa })
}

fn parse_validators(
    validators: Vec<Validator>,
) -> Result<BTreeMap<String, ed25519::PublicKey>, ChainError> {
    if validators.is_empty() {
        return Err(ChainError::EmptyValidators);
    }
    let mut parsed = BTreeMap::new();
    for validator in validators {
        if !tx::account_id(&validator.id) {
            return Err(ChainError::BadAccount);
        }
        let public = ed25519::PublicKey::try_from_bytes(&validator.public_key)
            .map_err(|_| ChainError::BadProposerKey)?;
        if parsed.insert(validator.id, public).is_some() {
            return Err(ChainError::BadAccount);
        }
    }
    Ok(parsed)
}

pub type SharedNode = Arc<ArkheNode>;

use blst::min_pk::{PublicKey as BlsPublicKey, Signature as BlsSignature};
use blst::BLST_ERROR;
use sha2::{Digest, Sha256};

use crate::error::ChainError;
use crate::tx::BlockHeader;

/// Domain of a citation from a sealed Arkhe block to an Ethereum execution block.
pub const ETH_LINK_DOMAIN: &[u8] = b"AKG:ETH:LINK:v1\0";
/// Domain for canonical finalized execution header leaf hashing.
const ETH_EXEC_LEAF_DOMAIN: &[u8] = b"AKG:ETH:EXEC:v1\0";
/// Domain for persisted Ethereum settlement proof digests.
const ETH_PROOF_DIGEST_DOMAIN: &[u8] = b"AKG:ETH:PROOF:v1\0";
/// Ethereum Beacon Consensus Spec sync committee domain type (`DOMAIN_SYNC_COMMITTEE`).
const DOMAIN_SYNC_COMMITTEE: [u8; 4] = [0x07, 0x00, 0x00, 0x00];
/// Ethereum Consensus Spec BLS12-381 POP DST for G2 signatures (`min_pk` scheme).
pub const ETH_BLS_DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

/// Maximum SSZ finality Merkle branch depth accepted during light-client verification.
pub const MAX_FINALITY_BRANCH_DEPTH: usize = 64;
/// Maximum Ethereum Merkle-Patricia Trie proof depth accepted during storage proof verification.
pub const MAX_MPT_DEPTH: usize = 64;
/// Maximum byte length of a single RLP-encoded MPT node.
pub const MAX_MPT_NODE_BYTES: usize = 8 * 1024;
/// Maximum sync committee size accepted during BLS12-381 verification (mainnet is 512).
pub const MAX_SYNC_COMMITTEE_SIZE: usize = 1024;

/// Timeout padrão de conexão TCP/TLS para clientes RPC HTTP/HTTPS endurecidos.
pub(crate) const DEFAULT_RPC_CONNECT_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(5);
/// Timeout padrão de requisição completa para clientes RPC HTTP/HTTPS endurecidos.
pub(crate) const DEFAULT_RPC_REQUEST_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(5);
/// Limite máximo de bytes aceitos no corpo de resposta HTTP de endpoints RPC (`2 MiB`).
pub(crate) const MAX_RPC_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Valida uma URL de endpoint RPC com política fail-closed via [`arkhe_core::egress`]:
/// exige `https://` fora de loopback, bloqueia `user:pass@` e rejeita IPs privados
/// (RFC1918, CGNAT, ULA), link-local e metadados de nuvem (`169.254.0.0/16`, `fe80::/10`,
/// `fd00:ec2::254`, `::ffff:169.254.0.0/112`, `metadata.google.internal`).
pub(crate) fn validate_rpc_endpoint_url(raw: &str) -> Result<reqwest::Url, ChainError> {
    arkhe_core::egress::validate_rpc_or_http_endpoint(raw, true)
        .map_err(|_| ChainError::RpcUnavailable)
}

/// Constrói um `reqwest::Client` endurecido canônico via [`arkhe_core::egress`] com
/// `Policy::none()`, `SafeEgressResolver`, `connect_timeout`, `timeout` e certificado raiz PEM/DER opcional.
pub(crate) fn build_hardened_rpc_client(
    timeout: std::time::Duration,
    custom_root_ca_pem: Option<&[u8]>,
) -> Result<reqwest::Client, ChainError> {
    let connect_timeout = DEFAULT_RPC_CONNECT_TIMEOUT.min(timeout);
    if let Some(ca_bytes) = custom_root_ca_pem {
        let cert = reqwest::Certificate::from_pem(ca_bytes)
            .or_else(|_| reqwest::Certificate::from_der(ca_bytes))
            .map_err(|_| ChainError::RpcAuth)?;
        arkhe_core::egress::build_hardened_http_client_with_root_ca(
            timeout,
            connect_timeout,
            true,
            Some(cert),
        )
        .map_err(|_| ChainError::RpcUnavailable)
    } else {
        arkhe_core::egress::build_hardened_http_client(timeout, connect_timeout, true)
            .map_err(|_| ChainError::RpcUnavailable)
    }
}

/// Lê o corpo de uma resposta HTTP impondo teto estrito de bytes (`max_bytes`).
pub(crate) async fn read_bounded_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, ChainError> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(ChainError::RpcUnavailable);
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|err| {
        if err.is_timeout() {
            ChainError::RpcTimeout
        } else {
            ChainError::RpcUnavailable
        }
    })? {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ChainError::RpcUnavailable);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Lê e desserializa um corpo JSON HTTP impondo teto estrito de bytes (`max_bytes`).
pub(crate) async fn read_bounded_json(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<serde_json::Value, ChainError> {
    let bytes = read_bounded_body(resp, max_bytes).await?;
    serde_json::from_slice(&bytes).map_err(|_| ChainError::RpcUnavailable)
}

/// Aplica os cabeçalhos W3C Trace Context (`traceparent` e opcionalmente `tracestate`)
/// do span ativo a uma requisição `reqwest::RequestBuilder`, sem sobrescrever cabeçalhos
/// já definidos explicitamente pelo chamador.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn apply_w3c_trace_headers_to_reqwest(
    req: reqwest::RequestBuilder,
) -> reqwest::RequestBuilder {
    arkhe_telemetry::apply_w3c_trace_headers(
        req,
        |builder, name| {
            builder
                .try_clone()
                .and_then(|cloned| cloned.build().ok())
                .is_some_and(|built| built.headers().contains_key(name))
        },
        |builder, name, value| builder.header(name, value),
    )
}

/// Aplica cabeçalhos W3C Trace Context previamente capturados (por exemplo, antes de
/// cruzar uma fronteira `std::thread::spawn`) a uma requisição `reqwest::RequestBuilder`,
/// sem sobrescrever cabeçalhos já definidos explicitamente pelo chamador.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn apply_captured_w3c_trace_headers_to_reqwest(
    mut req: reqwest::RequestBuilder,
    w3c_headers: &[(&'static str, String)],
) -> reqwest::RequestBuilder {
    if w3c_headers.is_empty() {
        return apply_w3c_trace_headers_to_reqwest(req);
    }
    for (name, value) in w3c_headers {
        let already_present = req
            .try_clone()
            .and_then(|cloned| cloned.build().ok())
            .is_some_and(|built| built.headers().contains_key(*name));
        if !already_present {
            req = req.header(*name, value);
        }
    }
    req
}

/// Authentication header configuration for HTTP/HTTPS JSON-RPC endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcAuth {
    Bearer(String),
    ApiKey { header: String, value: String },
}

impl RpcAuth {
    pub(crate) fn validate(&self) -> Result<(&str, String), ChainError> {
        match self {
            Self::Bearer(token) => {
                if token.is_empty()
                    || token.contains('\r')
                    || token.contains('\n')
                    || token.contains('\0')
                {
                    return Err(ChainError::RpcAuth);
                }
                Ok(("Authorization", format!("Bearer {token}")))
            }
            Self::ApiKey { header, value } => {
                if header.is_empty()
                    || value.is_empty()
                    || header.contains('\r')
                    || header.contains('\n')
                    || header.contains(':')
                    || header.contains('\0')
                    || value.contains('\r')
                    || value.contains('\n')
                    || value.contains('\0')
                {
                    return Err(ChainError::RpcAuth);
                }
                Ok((header.as_str(), value.clone()))
            }
        }
    }

    pub(crate) fn apply_reqwest(
        &self,
        builder: reqwest::RequestBuilder,
    ) -> Result<reqwest::RequestBuilder, ChainError> {
        let (name, value) = self.validate()?;
        Ok(builder.header(name, value))
    }

    fn format_header_line(&self) -> Result<String, ChainError> {
        let (name, value) = self.validate()?;
        Ok(format!("{name}: {value}\r\n"))
    }
}

/// Identifier of an Ethereum execution block, as supplied by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EthereumExecutionId {
    pub number: u64,
    pub hash: [u8; 32],
}

/// A checked pairing of one sealed Arkhe block with one execution identifier.
/// `settled` becomes true only after an `AnchorAttestation` is verified offline
/// and its digest is persisted in the snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EthereumLink {
    pub arkhe_height: u64,
    pub arkhe_block_hash: [u8; 32],
    pub state_root: [u8; 32],
    pub execution_number: u64,
    pub execution_hash: [u8; 32],
    pub commitment: [u8; 32],
    /// True only when a verified `AnchorAttestation` has been persisted for this height.
    pub settled: bool,
    /// True when confirmed by an execution client or verified `AnchorAttestation`.
    pub confirmed: bool,
    /// Persisted BLAKE3 digest of the verified light-client settlement proof, if settled via proof.
    pub proof_digest: Option<[u8; 32]>,
    /// Persisted BLAKE3 digest of the verified `AnchorAttestation`, if settled via gateway.
    pub attestation_digest: Option<[u8; 32]>,
}

pub fn ethereum_link_preimage(
    header: &BlockHeader,
    arkhe_block_hash: &[u8; 32],
    execution: EthereumExecutionId,
) -> Vec<u8> {
    let mut out = ETH_LINK_DOMAIN.to_vec();
    out.extend_from_slice(&header.block_number.to_be_bytes());
    out.extend_from_slice(arkhe_block_hash);
    out.extend_from_slice(&header.state_root);
    out.extend_from_slice(&execution.number.to_be_bytes());
    out.extend_from_slice(&execution.hash);
    out
}

pub fn ethereum_link_commitment(preimage: &[u8]) -> [u8; 32] {
    *blake3::hash(preimage).as_bytes()
}

pub fn ethereum_link(
    header: &BlockHeader,
    arkhe_block_hash: [u8; 32],
    execution: EthereumExecutionId,
) -> EthereumLink {
    ethereum_link_with_proof(header, arkhe_block_hash, execution, None)
}

pub fn ethereum_link_with_proof(
    header: &BlockHeader,
    arkhe_block_hash: [u8; 32],
    execution: EthereumExecutionId,
    proof_digest: Option<[u8; 32]>,
) -> EthereumLink {
    let preimage = ethereum_link_preimage(header, &arkhe_block_hash, execution);
    let settled = proof_digest.is_some();
    EthereumLink {
        arkhe_height: header.block_number,
        arkhe_block_hash,
        state_root: header.state_root,
        execution_number: execution.number,
        execution_hash: execution.hash,
        commitment: ethereum_link_commitment(&preimage),
        settled,
        confirmed: settled,
        proof_digest,
        attestation_digest: None,
    }
}

/// Ethereum Beacon Consensus `BeaconBlockHeader` with SSZ `hash_tree_root` computation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BeaconBlockHeader {
    pub slot: u64,
    pub proposer_index: u64,
    pub parent_root: [u8; 32],
    pub state_root: [u8; 32],
    pub body_root: [u8; 32],
}

impl BeaconBlockHeader {
    /// Compute the canonical SSZ `hash_tree_root` of this `BeaconBlockHeader` (5 fields padded to 8 chunks).
    pub fn hash_tree_root(&self) -> [u8; 32] {
        let mut slot_chunk = [0u8; 32];
        slot_chunk[..8].copy_from_slice(&self.slot.to_le_bytes());
        let mut proposer_chunk = [0u8; 32];
        proposer_chunk[..8].copy_from_slice(&self.proposer_index.to_le_bytes());
        let zero = [0u8; 32];

        let h01 = sha256_pair(&slot_chunk, &proposer_chunk);
        let h23 = sha256_pair(&self.parent_root, &self.state_root);
        let h45 = sha256_pair(&self.body_root, &zero);
        let h67 = sha256_pair(&zero, &zero);

        let h0123 = sha256_pair(&h01, &h23);
        let h4567 = sha256_pair(&h45, &h67);
        sha256_pair(&h0123, &h4567)
    }
}

/// Pinned Ethereum beacon light-client trust anchor required for offline settlement verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeaconTrustAnchor {
    /// 32-byte genesis validators root of the pinned Ethereum beacon network.
    pub genesis_validators_root: [u8; 32],
    /// 4-byte fork version active for the attested sync committee signature.
    pub fork_version: [u8; 4],
    /// Pinned 48-byte compressed BLS12-381 G1 public keys of the active sync committee.
    pub sync_committee_pubkeys: Vec<[u8; 48]>,
}

impl BeaconTrustAnchor {
    /// Validate that the trust anchor pins a non-zero genesis root and valid BLS12-381 committee keys.
    pub fn validate(&self) -> Result<(), ChainError> {
        if self.genesis_validators_root == [0u8; 32] {
            return Err(ChainError::EthereumProof(
                "unpinned_genesis_validators_root",
            ));
        }
        if self.sync_committee_pubkeys.is_empty()
            || self.sync_committee_pubkeys.len() > MAX_SYNC_COMMITTEE_SIZE
        {
            return Err(ChainError::EthereumProof("invalid_sync_committee_size"));
        }
        for pk_bytes in &self.sync_committee_pubkeys {
            let pk = BlsPublicKey::from_bytes(pk_bytes)
                .map_err(|_| ChainError::EthereumProof("invalid_sync_committee_pubkey"))?;
            pk.validate()
                .map_err(|_| ChainError::EthereumProof("invalid_sync_committee_pubkey"))?;
        }
        Ok(())
    }

    /// Compute the Ethereum Consensus Spec sync committee signing domain (`compute_domain`).
    pub fn sync_committee_domain(&self) -> [u8; 32] {
        let mut version_chunk = [0u8; 32];
        version_chunk[..4].copy_from_slice(&self.fork_version);
        let fork_data_root = sha256_pair(&version_chunk, &self.genesis_validators_root);
        let mut domain = [0u8; 32];
        domain[..4].copy_from_slice(&DOMAIN_SYNC_COMMITTEE);
        domain[4..].copy_from_slice(&fork_data_root[..28]);
        domain
    }

    /// Compute the Ethereum Consensus Spec `signing_root` for `object_root` under this trust anchor.
    pub fn signing_root(&self, object_root: &[u8; 32]) -> [u8; 32] {
        let domain = self.sync_committee_domain();
        sha256_pair(object_root, &domain)
    }
}

fn sha256_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

fn verify_ssz_merkle_branch(
    leaf: [u8; 32],
    branch: &[[u8; 32]],
    leaf_index: u64,
    expected_root: &[u8; 32],
    empty_err: &'static str,
    depth_err: &'static str,
    mismatch_err: &'static str,
) -> Result<(), ChainError> {
    if branch.is_empty() {
        return Err(ChainError::EthereumProof(empty_err));
    }
    if branch.len() > MAX_FINALITY_BRANCH_DEPTH {
        return Err(ChainError::EthereumProof(depth_err));
    }
    let mut current = leaf;
    let mut idx = leaf_index;
    for sibling in branch {
        current = if idx & 1 == 0 {
            sha256_pair(&current, sibling)
        } else {
            sha256_pair(sibling, &current)
        };
        idx >>= 1;
    }
    if idx != 0 || current != *expected_root {
        return Err(ChainError::EthereumProof(mismatch_err));
    }
    Ok(())
}

/// Finalized beacon light-client header attesting an Ethereum execution payload header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalizedExecutionHeader {
    pub slot: u64,
    pub beacon_block_root: [u8; 32],
    pub execution_number: u64,
    pub execution_hash: [u8; 32],
    pub state_root: [u8; 32],
    /// Attested beacon header signed by the pinned sync committee.
    pub attested_header: BeaconBlockHeader,
    /// Number of sync committee participants that signed `attested_header`.
    pub attested_participants: u32,
    /// Total sync committee size (e.g. 512 on Ethereum mainnet).
    pub committee_size: u32,
    /// SSZ participation bitfield (little-endian bit order) selecting committee signers.
    pub sync_committee_bits: Vec<u8>,
    /// 96-byte compressed BLS12-381 G2 aggregate signature over the attested header signing root.
    pub sync_committee_signature: [u8; 96],
    /// SHA-256 SSZ Merkle branch from `beacon_block_root` to `attested_header.state_root`.
    pub finality_branch: Vec<[u8; 32]>,
    pub finality_leaf_index: u64,
    /// SHA-256 SSZ Merkle branch from `execution_leaf(...)` to `beacon_block_root`.
    pub execution_branch: Vec<[u8; 32]>,
    pub execution_leaf_index: u64,
}

impl FinalizedExecutionHeader {
    /// Canonical execution payload leaf committed into the finalized beacon block root.
    pub fn execution_leaf(
        execution_number: u64,
        execution_hash: &[u8; 32],
        state_root: &[u8; 32],
    ) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(ETH_EXEC_LEAF_DOMAIN);
        hasher.update(execution_number.to_be_bytes());
        hasher.update(execution_hash);
        hasher.update(state_root);
        hasher.finalize().into()
    }

    pub fn verify(
        &self,
        execution: EthereumExecutionId,
        trust_anchor: &BeaconTrustAnchor,
    ) -> Result<(), ChainError> {
        trust_anchor.validate()?;
        if self.slot == 0
            || self.beacon_block_root == [0u8; 32]
            || self.execution_hash == [0u8; 32]
            || self.state_root == [0u8; 32]
            || self.attested_header.slot == 0
            || self.attested_header.state_root == [0u8; 32]
        {
            return Err(ChainError::EthereumProof("zero_finalized_header_field"));
        }
        if self.attested_header.slot < self.slot {
            return Err(ChainError::EthereumProof("attested_slot_before_finalized"));
        }
        if self.execution_number != execution.number || self.execution_hash != execution.hash {
            return Err(ChainError::EthereumConflict);
        }

        let committee_len = trust_anchor.sync_committee_pubkeys.len();
        if self.committee_size as usize != committee_len {
            return Err(ChainError::EthereumProof("sync_committee_size_mismatch"));
        }
        let expected_bitfield_len = committee_len.div_ceil(8);
        if self.sync_committee_bits.len() != expected_bitfield_len {
            return Err(ChainError::EthereumProof("invalid_sync_committee_bits"));
        }
        let remainder_bits = committee_len % 8;
        if remainder_bits != 0 {
            let unused_mask = !((1u8 << remainder_bits) - 1);
            if (self.sync_committee_bits[expected_bitfield_len - 1] & unused_mask) != 0 {
                return Err(ChainError::EthereumProof("invalid_sync_committee_bits"));
            }
        }

        let mut participating_pks = Vec::with_capacity(committee_len);
        for (idx, pk_bytes) in trust_anchor.sync_committee_pubkeys.iter().enumerate() {
            let byte = self.sync_committee_bits[idx / 8];
            if (byte & (1u8 << (idx % 8))) != 0 {
                let pk = BlsPublicKey::from_bytes(pk_bytes)
                    .map_err(|_| ChainError::EthereumProof("invalid_sync_committee_pubkey"))?;
                participating_pks.push(pk);
            }
        }
        let participants = participating_pks.len();
        if participants as u32 != self.attested_participants {
            return Err(ChainError::EthereumProof("sync_committee_bits_mismatch"));
        }
        if participants == 0 || (participants as u64) * 3 < (committee_len as u64) * 2 {
            return Err(ChainError::EthereumProof("sync_committee_quorum_absent"));
        }

        let signature = BlsSignature::from_bytes(&self.sync_committee_signature)
            .map_err(|_| ChainError::EthereumProof("invalid_bls_signature"))?;
        signature
            .validate(true)
            .map_err(|_| ChainError::EthereumProof("invalid_bls_signature"))?;

        let attested_root = self.attested_header.hash_tree_root();
        let signing_root = trust_anchor.signing_root(&attested_root);
        let pk_refs: Vec<&BlsPublicKey> = participating_pks.iter().collect();
        let bls_res = signature.fast_aggregate_verify(true, &signing_root, ETH_BLS_DST, &pk_refs);
        if bls_res != BLST_ERROR::BLST_SUCCESS {
            return Err(ChainError::EthereumProof(
                "bls_signature_verification_failed",
            ));
        }

        verify_ssz_merkle_branch(
            self.beacon_block_root,
            &self.finality_branch,
            self.finality_leaf_index,
            &self.attested_header.state_root,
            "empty_finality_branch",
            "finality_branch_too_deep",
            "finality_branch_mismatch",
        )?;

        let exec_leaf = Self::execution_leaf(
            self.execution_number,
            &self.execution_hash,
            &self.state_root,
        );
        verify_ssz_merkle_branch(
            exec_leaf,
            &self.execution_branch,
            self.execution_leaf_index,
            &self.beacon_block_root,
            "empty_execution_branch",
            "execution_branch_too_deep",
            "execution_branch_mismatch",
        )?;

        Ok(())
    }
}

/// Ethereum `eth_getProof` Merkle-Patricia account + storage proof for an anchored state root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthStorageProof {
    pub address: [u8; 20],
    pub storage_key: [u8; 32],
    pub storage_value: [u8; 32],
    pub account_proof: Vec<Vec<u8>>,
    pub storage_hash: [u8; 32],
    pub storage_proof: Vec<Vec<u8>>,
}

impl EthStorageProof {
    pub fn verify(
        &self,
        state_root: &[u8; 32],
        expected_arkhe_root: &[u8; 32],
    ) -> Result<(), ChainError> {
        if self.storage_value != *expected_arkhe_root {
            return Err(ChainError::EthereumProof("storage_value_mismatch"));
        }
        if self.storage_hash == [0u8; 32] {
            return Err(ChainError::EthereumProof("empty_storage_hash"));
        }
        let account_key = keccak256(&self.address);
        let account_rlp = verify_mpt_proof(state_root, &account_key, &self.account_proof)?;
        let account_fields = decode_rlp_list(&account_rlp)?;
        if account_fields.len() != 4 {
            return Err(ChainError::EthereumProof("malformed_account_rlp"));
        }
        if account_fields[2] != self.storage_hash {
            return Err(ChainError::EthereumProof("account_storage_root_mismatch"));
        }

        let slot_key = keccak256(&self.storage_key);
        let storage_rlp = verify_mpt_proof(&self.storage_hash, &slot_key, &self.storage_proof)?;
        let decoded_slot = decode_rlp_bytes(&storage_rlp)?;
        let canonical_expected = trim_leading_zeros(expected_arkhe_root);
        if decoded_slot != canonical_expected && decoded_slot != expected_arkhe_root.as_slice() {
            return Err(ChainError::EthereumProof("storage_proof_value_mismatch"));
        }
        Ok(())
    }
}

/// Complete offline-verifiable Ethereum settlement proof binding a finalized beacon header
/// to an `eth_getProof` Merkle-Patricia storage slot holding the Arkhe state root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthereumSettlementProof {
    pub finalized_header: FinalizedExecutionHeader,
    pub storage_proof: EthStorageProof,
}

impl EthereumSettlementProof {
    /// Deterministic BLAKE3 digest persisted in the chain snapshot once verified.
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(ETH_PROOF_DIGEST_DOMAIN);
        hasher.update(&self.finalized_header.slot.to_be_bytes());
        hasher.update(&self.finalized_header.beacon_block_root);
        hasher.update(&self.finalized_header.attested_header.hash_tree_root());
        hasher.update(&self.finalized_header.sync_committee_bits);
        hasher.update(&self.finalized_header.sync_committee_signature);
        hasher.update(&self.finalized_header.execution_number.to_be_bytes());
        hasher.update(&self.finalized_header.execution_hash);
        hasher.update(&self.finalized_header.state_root);
        hasher.update(&self.storage_proof.address);
        hasher.update(&self.storage_proof.storage_key);
        hasher.update(&self.storage_proof.storage_value);
        hasher.update(&self.storage_proof.storage_hash);
        *hasher.finalize().as_bytes()
    }

    pub fn verify(
        &self,
        execution: EthereumExecutionId,
        expected_arkhe_root: &[u8; 32],
        trust_anchor: &BeaconTrustAnchor,
    ) -> Result<[u8; 32], ChainError> {
        self.finalized_header.verify(execution, trust_anchor)?;
        self.storage_proof
            .verify(&self.finalized_header.state_root, expected_arkhe_root)?;
        Ok(self.digest())
    }
}

/// Reads an Ethereum execution block hash and optional finalized settlement proof.
/// [`AbsentExecutionRpc`] does not open a socket. [`HttpExecutionRpc`] opens
/// authenticated HTTP/HTTPS connections with optional custom TLS root CA certificates.
pub trait ExecutionRpc {
    fn execution_hash(&self, number: u64) -> Result<[u8; 32], ChainError>;

    /// Fetch a finalized light-client settlement proof for `link`, if supported by the client.
    /// Returning `Ok(None)` keeps `settled: false`.
    fn settlement_proof(
        &self,
        _link: &EthereumLink,
    ) -> Result<Option<EthereumSettlementProof>, ChainError> {
        Ok(None)
    }
}

/// No execution client is configured.
#[derive(Debug, Default, Clone, Copy)]
pub struct AbsentExecutionRpc;

impl ExecutionRpc for AbsentExecutionRpc {
    fn execution_hash(&self, _number: u64) -> Result<[u8; 32], ChainError> {
        Err(ChainError::RpcAbsent)
    }
}

/// JSON-RPC client for Ethereum execution endpoints supporting bearer/API-key authentication,
/// custom TLS root CA certificates, finalized header queries, and `eth_getProof` storage proofs.
#[derive(Debug, Clone)]
pub struct HttpExecutionRpc {
    pub endpoint: String,
    pub auth: Option<RpcAuth>,
    pub custom_root_ca_pem: Option<Vec<u8>>,
    pub anchor_contract: Option<[u8; 20]>,
    pub storage_key: Option<[u8; 32]>,
}

impl HttpExecutionRpc {
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            auth: None,
            custom_root_ca_pem: None,
            anchor_contract: None,
            storage_key: None,
        }
    }

    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        self.auth = Some(RpcAuth::Bearer(token.into()));
        self
    }

    pub fn with_api_key(mut self, header: impl Into<String>, value: impl Into<String>) -> Self {
        self.auth = Some(RpcAuth::ApiKey {
            header: header.into(),
            value: value.into(),
        });
        self
    }

    pub fn with_root_ca_pem(mut self, pem: Vec<u8>) -> Self {
        self.custom_root_ca_pem = Some(pem);
        self
    }

    pub fn with_anchor_storage(mut self, contract: [u8; 20], storage_key: [u8; 32]) -> Self {
        self.anchor_contract = Some(contract);
        self.storage_key = Some(storage_key);
        self
    }

    /// Latest execution block number. A pruned node can refuse an old number
    /// and still answer this one. The number is not a finality signal.
    pub fn head_number(&self) -> Result<u64, ChainError> {
        let value = self.rpc("eth_blockNumber", "[]")?;
        let Some(text) = value.get("result").and_then(|item| item.as_str()) else {
            return Err(ChainError::RpcUnavailable);
        };
        parse_hex_u64(text)
    }

    /// Fetch the finalized execution block `(number, hash, state_root)` via
    /// `eth_getBlockByNumber("finalized", false)`.
    pub fn finalized_block(&self) -> Result<(u64, [u8; 32], [u8; 32]), ChainError> {
        let value = self.rpc("eth_getBlockByNumber", r#"["finalized",false]"#)?;
        let Some(result) = value.get("result").filter(|v| v.is_object()) else {
            return Err(ChainError::RpcUnavailable);
        };
        let number = result
            .get("number")
            .and_then(|v| v.as_str())
            .ok_or(ChainError::RpcUnavailable)?;
        let hash = result
            .get("hash")
            .and_then(|v| v.as_str())
            .ok_or(ChainError::RpcUnavailable)?;
        let state_root = result
            .get("stateRoot")
            .and_then(|v| v.as_str())
            .ok_or(ChainError::RpcUnavailable)?;
        Ok((
            parse_hex_u64(number)?,
            parse_hex_bytes32(hash)?,
            parse_hex_bytes32(state_root)?,
        ))
    }

    /// Query `eth_getProof` for `address` and `storage_key` at `block_number`.
    pub fn get_proof(
        &self,
        address: [u8; 20],
        storage_key: [u8; 32],
        block_number: u64,
    ) -> Result<EthStorageProof, ChainError> {
        let params = format!(
            r#"["0x{}",["0x{}"],"0x{block_number:x}"]"#,
            hex::encode(address),
            hex::encode(storage_key)
        );
        let value = self.rpc("eth_getProof", &params)?;
        let Some(result) = value.get("result").filter(|v| v.is_object()) else {
            return Err(ChainError::RpcUnavailable);
        };
        let storage_hash = result
            .get("storageHash")
            .and_then(|v| v.as_str())
            .ok_or(ChainError::EthereumProof("missing_storage_hash"))?;
        let storage_hash = parse_hex_bytes32(storage_hash)?;
        let account_proof = parse_hex_node_list(
            result
                .get("accountProof")
                .and_then(|v| v.as_array())
                .ok_or(ChainError::EthereumProof("missing_account_proof"))?,
        )?;
        let sp_entry = result
            .get("storageProof")
            .and_then(|v| v.as_array())
            .and_then(|arr| arr.first())
            .ok_or(ChainError::EthereumProof("missing_storage_proof"))?;
        let storage_value = sp_entry
            .get("value")
            .and_then(|v| v.as_str())
            .ok_or(ChainError::EthereumProof("missing_storage_value"))?;
        let storage_value = parse_hex_padded32(storage_value)?;
        let storage_proof = parse_hex_node_list(
            sp_entry
                .get("proof")
                .and_then(|v| v.as_array())
                .ok_or(ChainError::EthereumProof("missing_storage_proof"))?,
        )?;
        Ok(EthStorageProof {
            address,
            storage_key,
            storage_value,
            account_proof,
            storage_hash,
            storage_proof,
        })
    }

    fn rpc(&self, method: &str, params: &str) -> Result<serde_json::Value, ChainError> {
        let body =
            format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{method}\",\"params\":{params}}}");
        let raw = post_json_with_config(
            &self.endpoint,
            &body,
            self.auth.as_ref(),
            self.custom_root_ca_pem.as_deref(),
        )
        .map_err(|err| {
            if err == ChainError::RpcAuth {
                ChainError::GatewayAuth
            } else {
                err
            }
        })?;
        let value: serde_json::Value =
            serde_json::from_str(&raw).map_err(|_| ChainError::RpcUnavailable)?;
        if value.get("error").is_some_and(|e| !e.is_null()) {
            return Err(ChainError::RpcUnavailable);
        }
        Ok(value)
    }
}

impl ExecutionRpc for HttpExecutionRpc {
    fn execution_hash(&self, number: u64) -> Result<[u8; 32], ChainError> {
        let value = self.rpc("eth_getBlockByNumber", &format!("[\"0x{number:x}\",false]"))?;
        let Some(text) = value.pointer("/result/hash").and_then(|item| item.as_str()) else {
            return Err(ChainError::RpcUnavailable);
        };
        parse_hex_bytes32(text)
    }

    fn settlement_proof(
        &self,
        link: &EthereumLink,
    ) -> Result<Option<EthereumSettlementProof>, ChainError> {
        let (Some(contract), Some(storage_key)) = (self.anchor_contract, self.storage_key) else {
            return Ok(None);
        };
        let (fin_number, fin_hash, fin_state_root) = self.finalized_block()?;
        if fin_number < link.execution_number {
            return Err(ChainError::EthereumProof("execution_not_finalized"));
        }
        let header_resp = self.rpc(
            "arkhe_getFinalizedHeader",
            &format!("[\"0x{:x}\"]", link.execution_number),
        )?;
        let Some(h) = header_resp.get("result").filter(|v| v.is_object()) else {
            return Err(ChainError::EthereumProof("missing_finalized_header"));
        };
        let slot = h
            .get("slot")
            .and_then(|v| v.as_u64())
            .ok_or(ChainError::EthereumProof("invalid_finalized_header"))?;
        let beacon_block_root = parse_hex_bytes32(
            h.get("beaconBlockRoot")
                .and_then(|v| v.as_str())
                .ok_or(ChainError::EthereumProof("invalid_finalized_header"))?,
        )?;
        let execution_number = if let Some(n) = h.get("executionNumber").and_then(|v| v.as_u64()) {
            n
        } else {
            fin_number
        };
        let execution_hash = if let Some(s) = h.get("executionHash").and_then(|v| v.as_str()) {
            parse_hex_bytes32(s)?
        } else {
            fin_hash
        };
        let state_root = if let Some(s) = h.get("stateRoot").and_then(|v| v.as_str()) {
            parse_hex_bytes32(s)?
        } else {
            fin_state_root
        };
        let attested_obj = h
            .get("attestedHeader")
            .filter(|v| v.is_object())
            .ok_or(ChainError::EthereumProof("invalid_finalized_header"))?;
        let attested_header = BeaconBlockHeader {
            slot: attested_obj
                .get("slot")
                .and_then(|v| v.as_u64())
                .ok_or(ChainError::EthereumProof("invalid_finalized_header"))?,
            proposer_index: attested_obj
                .get("proposerIndex")
                .and_then(|v| v.as_u64())
                .ok_or(ChainError::EthereumProof("invalid_finalized_header"))?,
            parent_root: parse_hex_bytes32(
                attested_obj
                    .get("parentRoot")
                    .and_then(|v| v.as_str())
                    .ok_or(ChainError::EthereumProof("invalid_finalized_header"))?,
            )?,
            state_root: parse_hex_bytes32(
                attested_obj
                    .get("stateRoot")
                    .and_then(|v| v.as_str())
                    .ok_or(ChainError::EthereumProof("invalid_finalized_header"))?,
            )?,
            body_root: parse_hex_bytes32(
                attested_obj
                    .get("bodyRoot")
                    .and_then(|v| v.as_str())
                    .ok_or(ChainError::EthereumProof("invalid_finalized_header"))?,
            )?,
        };
        let sync_committee_bits_hex = h
            .get("syncCommitteeBits")
            .and_then(|v| v.as_str())
            .ok_or(ChainError::EthereumProof("invalid_finalized_header"))?;
        let sync_committee_bits = hex::decode(
            sync_committee_bits_hex
                .strip_prefix("0x")
                .unwrap_or(sync_committee_bits_hex),
        )
        .map_err(|_| ChainError::EthereumProof("invalid_sync_committee_bits"))?;
        let sync_committee_sig_hex = h
            .get("syncCommitteeSignature")
            .and_then(|v| v.as_str())
            .ok_or(ChainError::EthereumProof("invalid_finalized_header"))?;
        let sync_committee_sig_raw = hex::decode(
            sync_committee_sig_hex
                .strip_prefix("0x")
                .unwrap_or(sync_committee_sig_hex),
        )
        .map_err(|_| ChainError::EthereumProof("invalid_bls_signature"))?;
        let sync_committee_signature: [u8; 96] = sync_committee_sig_raw
            .try_into()
            .map_err(|_| ChainError::EthereumProof("invalid_bls_signature"))?;

        let attested_participants =
            h.get("attestedParticipants")
                .and_then(|v| v.as_u64())
                .ok_or(ChainError::EthereumProof("invalid_finalized_header"))? as u32;
        let committee_size =
            h.get("committeeSize")
                .and_then(|v| v.as_u64())
                .ok_or(ChainError::EthereumProof("invalid_finalized_header"))? as u32;
        let finality_leaf_index = h
            .get("finalityLeafIndex")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let finality_branch = parse_hex_branch(
            h.get("finalityBranch")
                .and_then(|v| v.as_array())
                .ok_or(ChainError::EthereumProof("invalid_finalized_header"))?,
            "finality_branch_too_deep",
        )?;
        let execution_leaf_index = h
            .get("executionLeafIndex")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let execution_branch = parse_hex_branch(
            h.get("executionBranch")
                .and_then(|v| v.as_array())
                .ok_or(ChainError::EthereumProof("invalid_finalized_header"))?,
            "execution_branch_too_deep",
        )?;

        let storage_proof = self.get_proof(contract, storage_key, link.execution_number)?;
        Ok(Some(EthereumSettlementProof {
            finalized_header: FinalizedExecutionHeader {
                slot,
                beacon_block_root,
                execution_number,
                execution_hash,
                state_root,
                attested_header,
                attested_participants,
                committee_size,
                sync_committee_bits,
                sync_committee_signature,
                finality_branch,
                finality_leaf_index,
                execution_branch,
                execution_leaf_index,
            },
            storage_proof,
        }))
    }
}

fn parse_hex_branch(
    items: &[serde_json::Value],
    depth_err: &'static str,
) -> Result<Vec<[u8; 32]>, ChainError> {
    if items.len() > MAX_FINALITY_BRANCH_DEPTH {
        return Err(ChainError::EthereumProof(depth_err));
    }
    let mut branch = Vec::with_capacity(items.len());
    for item in items {
        let s = item
            .as_str()
            .ok_or(ChainError::EthereumProof("invalid_finalized_header"))?;
        branch.push(parse_hex_bytes32(s)?);
    }
    Ok(branch)
}

fn parse_hex_u64(text: &str) -> Result<u64, ChainError> {
    let hex = text.strip_prefix("0x").unwrap_or(text);
    if hex.is_empty() || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ChainError::RpcUnavailable);
    }
    u64::from_str_radix(hex, 16).map_err(|_| ChainError::RpcUnavailable)
}

fn parse_hex_bytes32(text: &str) -> Result<[u8; 32], ChainError> {
    let hex_str = text.strip_prefix("0x").unwrap_or(text);
    if hex_str.len() != 64 || !hex_str.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ChainError::RpcUnavailable);
    }
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex_str[index * 2..index * 2 + 2], 16)
            .map_err(|_| ChainError::RpcUnavailable)?;
    }
    Ok(out)
}

fn parse_hex_padded32(text: &str) -> Result<[u8; 32], ChainError> {
    let hex_str = text.strip_prefix("0x").unwrap_or(text);
    if hex_str.is_empty()
        || hex_str.len() > 64
        || !hex_str.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(ChainError::EthereumProof("invalid_storage_value_hex"));
    }
    let padded = format!("{hex_str:0>64}");
    parse_hex_bytes32(&padded)
}

fn parse_hex_node_list(items: &[serde_json::Value]) -> Result<Vec<Vec<u8>>, ChainError> {
    if items.is_empty() || items.len() > MAX_MPT_DEPTH {
        return Err(ChainError::EthereumProof("mpt_depth_out_of_bounds"));
    }
    let mut nodes = Vec::with_capacity(items.len());
    for item in items {
        let text = item
            .as_str()
            .ok_or(ChainError::EthereumProof("invalid_mpt_node"))?;
        let hex_str = text.strip_prefix("0x").unwrap_or(text);
        let bytes =
            hex::decode(hex_str).map_err(|_| ChainError::EthereumProof("invalid_mpt_node"))?;
        if bytes.is_empty() || bytes.len() > MAX_MPT_NODE_BYTES {
            return Err(ChainError::EthereumProof("mpt_node_size_out_of_bounds"));
        }
        nodes.push(bytes);
    }
    Ok(nodes)
}

pub(crate) fn post_json_authenticated(
    endpoint: &str,
    body: &str,
    bearer_token: Option<&str>,
) -> Result<String, ChainError> {
    let auth = bearer_token
        .filter(|token| !token.trim().is_empty())
        .map(|token| RpcAuth::Bearer(token.to_string()));
    post_json_with_config(endpoint, body, auth.as_ref(), None)
}

pub(crate) fn post_json_with_config(
    endpoint: &str,
    body: &str,
    auth: Option<&RpcAuth>,
    custom_root_ca_pem: Option<&[u8]>,
) -> Result<String, ChainError> {
    use std::net::ToSocketAddrs;

    let parsed_url = validate_rpc_endpoint_url(endpoint)?;
    let secure = parsed_url.scheme() == "https";
    let auth_header = match auth {
        Some(cfg) => cfg.format_header_line()?,
        None => String::new(),
    };
    let host_raw = parsed_url.host_str().ok_or(ChainError::RpcUnavailable)?;
    let bare_host = host_raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_raw);
    let port = parsed_url
        .port_or_known_default()
        .ok_or(ChainError::RpcUnavailable)?;
    let host_header = match parsed_url.port() {
        Some(explicit_port) => format!("{host_raw}:{explicit_port}"),
        None => host_raw.to_string(),
    };
    let path_and_query = match parsed_url.query() {
        Some(q) => format!("{}?{q}", parsed_url.path()),
        None => parsed_url.path().to_string(),
    };

    let tls_connector = if secure {
        let mut builder = native_tls::TlsConnector::builder();
        if let Some(ca_bytes) = custom_root_ca_pem {
            let cert = native_tls::Certificate::from_pem(ca_bytes)
                .or_else(|_| native_tls::Certificate::from_der(ca_bytes))
                .map_err(|_| ChainError::RpcAuth)?;
            builder.add_root_certificate(cert);
        }
        Some(builder.build().map_err(|_| ChainError::RpcUnavailable)?)
    } else {
        None
    };

    let resolved_addrs: Vec<std::net::SocketAddr> = (bare_host, port)
        .to_socket_addrs()
        .map_err(|_| ChainError::RpcUnavailable)?
        .collect();
    let addrs = arkhe_core::egress::SafeEgressResolver::new(true)
        .validate_addrs(resolved_addrs)
        .map_err(|_| ChainError::RpcUnavailable)?;
    let mut stream_opt = None;
    let mut last_timed_out = false;
    for addr in addrs {
        match std::net::TcpStream::connect_timeout(&addr, DEFAULT_RPC_CONNECT_TIMEOUT) {
            Ok(s) => {
                stream_opt = Some(s);
                break;
            }
            Err(err) => {
                last_timed_out = err.kind() == std::io::ErrorKind::TimedOut;
            }
        }
    }
    let mut stream = stream_opt.ok_or(if last_timed_out {
        ChainError::RpcTimeout
    } else {
        ChainError::RpcUnavailable
    })?;
    stream
        .set_read_timeout(Some(DEFAULT_RPC_REQUEST_TIMEOUT))
        .map_err(|_| ChainError::RpcTimeout)?;
    stream
        .set_write_timeout(Some(DEFAULT_RPC_REQUEST_TIMEOUT))
        .map_err(|_| ChainError::RpcTimeout)?;
    let request = format!(
        "POST {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\n{auth_header}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let raw = if let Some(connector) = tls_connector {
        let mut tls = connector
            .connect(bare_host, stream)
            .map_err(|_| ChainError::RpcUnavailable)?;
        read_response(&mut tls, &request)?
    } else {
        read_response(&mut stream, &request)?
    };
    String::from_utf8(raw).map_err(|_| ChainError::RpcUnavailable)
}

fn read_response<S: std::io::Read + std::io::Write>(
    stream: &mut S,
    request: &str,
) -> Result<Vec<u8>, ChainError> {
    std::io::Write::write_all(stream, request.as_bytes())
        .map_err(|_| ChainError::RpcUnavailable)?;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(body) = take_body(&buf)? {
            return Ok(body);
        }
        let read = stream.read(&mut tmp).map_err(|_| ChainError::RpcTimeout)?;
        if read == 0 {
            return take_body_at_end(&buf);
        }
        if buf.len().saturating_add(read) > MAX_RPC_RESPONSE_BYTES + 16 * 1024 {
            return Err(ChainError::RpcUnavailable);
        }
        buf.extend_from_slice(&tmp[..read]);
    }
}

fn check_http_status(head: &str) -> Result<(), ChainError> {
    if head.starts_with("HTTP/1.1 401")
        || head.starts_with("HTTP/1.0 401")
        || head.starts_with("HTTP/1.1 403")
        || head.starts_with("HTTP/1.0 403")
    {
        return Err(ChainError::RpcAuth);
    }
    if !head.starts_with("HTTP/1.1 200")
        && !head.starts_with("HTTP/1.0 200")
        && !head.starts_with("HTTP/1.1 201")
        && !head.starts_with("HTTP/1.0 201")
    {
        return Err(ChainError::RpcUnavailable);
    }
    Ok(())
}

fn take_body(buf: &[u8]) -> Result<Option<Vec<u8>>, ChainError> {
    let Some(split) = header_end(buf) else {
        return Ok(None);
    };
    let head = std::str::from_utf8(&buf[..split]).map_err(|_| ChainError::RpcUnavailable)?;
    check_http_status(head)?;
    let payload = &buf[split + 4..];
    if chunked(head) {
        return decode_chunked(payload);
    }
    match content_length(head) {
        Some(len) if len > MAX_RPC_RESPONSE_BYTES => Err(ChainError::RpcUnavailable),
        Some(len) if payload.len() >= len => Ok(Some(payload[..len].to_vec())),
        Some(_) => Ok(None),
        None => {
            if payload.len() > MAX_RPC_RESPONSE_BYTES {
                Err(ChainError::RpcUnavailable)
            } else {
                Ok(None)
            }
        }
    }
}

fn take_body_at_end(buf: &[u8]) -> Result<Vec<u8>, ChainError> {
    let split = header_end(buf).ok_or(ChainError::RpcUnavailable)?;
    let head = std::str::from_utf8(&buf[..split]).map_err(|_| ChainError::RpcUnavailable)?;
    check_http_status(head)?;
    let payload = &buf[split + 4..];
    if chunked(head) {
        return match decode_chunked(payload)? {
            Some(body) => Ok(body),
            None => Err(ChainError::RpcUnavailable),
        };
    }
    if let Some(len) = content_length(head) {
        if len > MAX_RPC_RESPONSE_BYTES || payload.len() < len {
            return Err(ChainError::RpcUnavailable);
        }
        return Ok(payload[..len].to_vec());
    }
    if payload.len() > MAX_RPC_RESPONSE_BYTES {
        return Err(ChainError::RpcUnavailable);
    }
    Ok(payload.to_vec())
}

fn header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|mark| mark == b"\r\n\r\n")
}

fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

fn chunked(head: &str) -> bool {
    header_value(head, "transfer-encoding")
        .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"))
}

fn content_length(head: &str) -> Option<usize> {
    header_value(head, "content-length")?.parse().ok()
}

/// `Ok(None)` means the chunked body is not complete yet.
fn decode_chunked(mut payload: &[u8]) -> Result<Option<Vec<u8>>, ChainError> {
    let mut out = Vec::new();
    loop {
        let Some(line_end) = payload.windows(2).position(|mark| mark == b"\r\n") else {
            return Ok(None);
        };
        let line =
            std::str::from_utf8(&payload[..line_end]).map_err(|_| ChainError::RpcUnavailable)?;
        let size_hex = line.split(';').next().unwrap_or(line).trim();
        let size = usize::from_str_radix(size_hex, 16).map_err(|_| ChainError::RpcUnavailable)?;
        if size > MAX_RPC_RESPONSE_BYTES {
            return Err(ChainError::RpcUnavailable);
        }
        let data_at = line_end + 2;
        if size == 0 {
            return Ok(Some(out));
        }
        if payload.len() < data_at + size + 2 {
            return Ok(None);
        }
        if &payload[data_at + size..data_at + size + 2] != b"\r\n" {
            return Err(ChainError::RpcUnavailable);
        }
        if out.len().saturating_add(size) > MAX_RPC_RESPONSE_BYTES {
            return Err(ChainError::RpcUnavailable);
        }
        out.extend_from_slice(&payload[data_at..data_at + size]);
        payload = &payload[data_at + size + 2..];
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust Ethereum Keccak-256 + RLP + Merkle-Patricia Trie proof verifier
// ---------------------------------------------------------------------------

/// Standard Ethereum Keccak-256 (0x01 domain separator, 1088-bit rate).
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    const RC: [u64; 24] = [
        0x0000_0000_0000_0001,
        0x0000_0000_0000_8082,
        0x8000_0000_0000_808a,
        0x8000_0000_8000_8000,
        0x0000_0000_0000_808b,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8009,
        0x0000_0000_0000_008a,
        0x0000_0000_0000_0088,
        0x0000_0000_8000_8009,
        0x0000_0000_8000_000a,
        0x0000_0000_8000_808b,
        0x8000_0000_0000_008b,
        0x8000_0000_0000_8089,
        0x8000_0000_0000_8003,
        0x8000_0000_0000_8002,
        0x8000_0000_0000_0080,
        0x0000_0000_0000_800a,
        0x8000_0000_8000_000a,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8080,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8008,
    ];
    const RHO: [u32; 24] = [
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
    ];
    const PI: [usize; 24] = [
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
    ];

    fn keccak_f1600(st: &mut [u64; 25]) {
        for &rc in &RC {
            let mut c = [0u64; 5];
            for x in 0..5 {
                c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
            }
            for x in 0..5 {
                let t = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
                for y in (0..25).step_by(5) {
                    st[x + y] ^= t;
                }
            }
            let mut last = st[1];
            for i in 0..24 {
                let j = PI[i];
                let tmp = st[j];
                st[j] = last.rotate_left(RHO[i]);
                last = tmp;
            }
            for y in (0..25).step_by(5) {
                let t = [st[y], st[y + 1], st[y + 2], st[y + 3], st[y + 4]];
                for x in 0..5 {
                    st[y + x] ^= (!t[(x + 1) % 5]) & t[(x + 2) % 5];
                }
            }
            st[0] ^= rc;
        }
    }

    let mut st = [0u64; 25];
    let (chunks, rem) = data.as_chunks::<RATE>();
    for chunk in chunks {
        for (i, word) in chunk.as_chunks::<8>().0.iter().enumerate() {
            st[i] ^= u64::from_le_bytes(*word);
        }
        keccak_f1600(&mut st);
    }
    let mut block = [0u8; RATE];
    block[..rem.len()].copy_from_slice(rem);
    block[rem.len()] ^= 0x01;
    block[RATE - 1] ^= 0x80;
    for (i, word) in block.as_chunks::<8>().0.iter().enumerate() {
        st[i] ^= u64::from_le_bytes(*word);
    }
    keccak_f1600(&mut st);

    let mut out = [0u8; 32];
    for (i, chunk) in out.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        *chunk = st[i].to_le_bytes();
    }
    out
}

fn trim_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first_non_zero = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[first_non_zero..]
}

fn decode_rlp_item(input: &[u8]) -> Result<(bool, &[u8], usize), ChainError> {
    let &first = input
        .first()
        .ok_or(ChainError::EthereumProof("malformed_rlp"))?;
    match first {
        0x00..=0x7f => Ok((false, &input[0..1], 1)),
        0x80..=0xb7 => {
            let len = (first - 0x80) as usize;
            let end = 1 + len;
            if end > input.len() || (len == 1 && input[1] < 0x80) {
                return Err(ChainError::EthereumProof("malformed_rlp"));
            }
            Ok((false, &input[1..end], end))
        }
        0xb8..=0xbf => {
            let len_bytes = (first - 0xb7) as usize;
            if 1 + len_bytes > input.len() || input[1] == 0 {
                return Err(ChainError::EthereumProof("malformed_rlp"));
            }
            let len = read_be_usize(&input[1..1 + len_bytes])?;
            if len < 56 {
                return Err(ChainError::EthereumProof("malformed_rlp"));
            }
            let start = 1 + len_bytes;
            let end = start
                .checked_add(len)
                .ok_or(ChainError::EthereumProof("malformed_rlp"))?;
            if end > input.len() {
                return Err(ChainError::EthereumProof("malformed_rlp"));
            }
            Ok((false, &input[start..end], end))
        }
        0xc0..=0xf7 => {
            let len = (first - 0xc0) as usize;
            let end = 1 + len;
            if end > input.len() {
                return Err(ChainError::EthereumProof("malformed_rlp"));
            }
            Ok((true, &input[1..end], end))
        }
        0xf8..=0xff => {
            let len_bytes = (first - 0xf7) as usize;
            if 1 + len_bytes > input.len() || input[1] == 0 {
                return Err(ChainError::EthereumProof("malformed_rlp"));
            }
            let len = read_be_usize(&input[1..1 + len_bytes])?;
            if len < 56 {
                return Err(ChainError::EthereumProof("malformed_rlp"));
            }
            let start = 1 + len_bytes;
            let end = start
                .checked_add(len)
                .ok_or(ChainError::EthereumProof("malformed_rlp"))?;
            if end > input.len() {
                return Err(ChainError::EthereumProof("malformed_rlp"));
            }
            Ok((true, &input[start..end], end))
        }
    }
}

fn read_be_usize(bytes: &[u8]) -> Result<usize, ChainError> {
    if bytes.len() > std::mem::size_of::<usize>() {
        return Err(ChainError::EthereumProof("malformed_rlp"));
    }
    let mut val = 0usize;
    for &b in bytes {
        val = (val << 8) | (b as usize);
    }
    Ok(val)
}

fn decode_rlp_bytes(input: &[u8]) -> Result<&[u8], ChainError> {
    let (is_list, payload, consumed) = decode_rlp_item(input)?;
    if is_list || consumed != input.len() {
        return Err(ChainError::EthereumProof("malformed_rlp"));
    }
    Ok(payload)
}

fn decode_rlp_list(input: &[u8]) -> Result<Vec<&[u8]>, ChainError> {
    let (is_list, mut rest, consumed) = decode_rlp_item(input)?;
    if !is_list || consumed != input.len() {
        return Err(ChainError::EthereumProof("malformed_rlp"));
    }
    let mut items = Vec::new();
    while !rest.is_empty() {
        let (_, payload, step) = decode_rlp_item(rest)?;
        items.push(payload);
        rest = &rest[step..];
    }
    Ok(items)
}

fn decode_hp_path(encoded: &[u8]) -> Result<(bool, Vec<u8>), ChainError> {
    let &first = encoded
        .first()
        .ok_or(ChainError::EthereumProof("malformed_mpt_path"))?;
    let flag = first >> 4;
    let is_leaf = match flag {
        0 | 1 => false,
        2 | 3 => true,
        _ => return Err(ChainError::EthereumProof("malformed_mpt_path")),
    };
    let odd = (flag & 1) == 1;
    let mut nibbles = Vec::with_capacity(encoded.len() * 2);
    if odd {
        nibbles.push(first & 0x0f);
    } else if (first & 0x0f) != 0 {
        return Err(ChainError::EthereumProof("malformed_mpt_path"));
    }
    for &byte in &encoded[1..] {
        nibbles.push(byte >> 4);
        nibbles.push(byte & 0x0f);
    }
    Ok((is_leaf, nibbles))
}

fn bytes_to_nibbles(key: &[u8; 32]) -> Vec<u8> {
    let mut nibbles = Vec::with_capacity(64);
    for &b in key {
        nibbles.push(b >> 4);
        nibbles.push(b & 0x0f);
    }
    nibbles
}

/// Verify an Ethereum Merkle-Patricia Trie inclusion proof for `key_hash` against `root`.
pub fn verify_mpt_proof(
    root: &[u8; 32],
    key_hash: &[u8; 32],
    proof_nodes: &[Vec<u8>],
) -> Result<Vec<u8>, ChainError> {
    if proof_nodes.is_empty() || proof_nodes.len() > MAX_MPT_DEPTH {
        return Err(ChainError::EthereumProof("mpt_depth_out_of_bounds"));
    }
    let key_nibbles = bytes_to_nibbles(key_hash);
    let mut key_pos = 0usize;
    let mut expected_hash: Option<[u8; 32]> = Some(*root);

    for (idx, node) in proof_nodes.iter().enumerate() {
        if node.is_empty() || node.len() > MAX_MPT_NODE_BYTES {
            return Err(ChainError::EthereumProof("mpt_node_size_out_of_bounds"));
        }
        if let Some(expected) = expected_hash {
            if keccak256(node) != expected {
                return Err(ChainError::EthereumProof("mpt_node_hash_mismatch"));
            }
        }
        let items = decode_rlp_list(node)?;
        match items.len() {
            17 => {
                if key_pos == key_nibbles.len() {
                    if idx + 1 != proof_nodes.len() || items[16].is_empty() {
                        return Err(ChainError::EthereumProof("mpt_value_missing"));
                    }
                    return Ok(items[16].to_vec());
                }
                let next_nibble = key_nibbles[key_pos] as usize;
                let child = items[next_nibble];
                key_pos += 1;
                if child.len() == 32 {
                    expected_hash = Some(
                        child
                            .try_into()
                            .map_err(|_| ChainError::EthereumProof("mpt_child_invalid"))?,
                    );
                } else {
                    return Err(ChainError::EthereumProof("mpt_branch_missing_child"));
                }
            }
            2 => {
                let (is_leaf, path) = decode_hp_path(items[0])?;
                if key_pos + path.len() > key_nibbles.len()
                    || key_nibbles[key_pos..key_pos + path.len()] != path[..]
                {
                    return Err(ChainError::EthereumProof("mpt_key_path_mismatch"));
                }
                key_pos += path.len();
                if is_leaf {
                    if key_pos != key_nibbles.len() || idx + 1 != proof_nodes.len() {
                        return Err(ChainError::EthereumProof("mpt_leaf_incomplete"));
                    }
                    return Ok(items[1].to_vec());
                }
                let child = items[1];
                if child.len() == 32 {
                    expected_hash = Some(
                        child
                            .try_into()
                            .map_err(|_| ChainError::EthereumProof("mpt_child_invalid"))?,
                    );
                } else {
                    return Err(ChainError::EthereumProof("mpt_extension_invalid"));
                }
            }
            _ => return Err(ChainError::EthereumProof("malformed_mpt_node")),
        }
    }
    Err(ChainError::EthereumProof("mpt_proof_truncated"))
}

/// RLP-encode a byte string (utility for constructing deterministic test proofs).
pub fn encode_rlp_bytes(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() == 1 && bytes[0] < 0x80 {
        return vec![bytes[0]];
    }
    let mut out = Vec::new();
    if bytes.len() <= 55 {
        out.push(0x80 + bytes.len() as u8);
    } else {
        let len_be = encode_usize_be(bytes.len());
        out.push(0xb7 + len_be.len() as u8);
        out.extend_from_slice(&len_be);
    }
    out.extend_from_slice(bytes);
    out
}

/// RLP-encode a list of already-RLP-encoded items.
pub fn encode_rlp_list(encoded_items: &[Vec<u8>]) -> Vec<u8> {
    let payload_len: usize = encoded_items.iter().map(Vec::len).sum();
    let mut out = Vec::new();
    if payload_len <= 55 {
        out.push(0xc0 + payload_len as u8);
    } else {
        let len_be = encode_usize_be(payload_len);
        out.push(0xf7 + len_be.len() as u8);
        out.extend_from_slice(&len_be);
    }
    for item in encoded_items {
        out.extend_from_slice(item);
    }
    out
}

fn encode_usize_be(len: usize) -> Vec<u8> {
    let bytes = len.to_be_bytes();
    let first = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len() - 1);
    bytes[first..].to_vec()
}

/// Construct a valid single-leaf MPT root and proof for `key_hash -> value`.
pub fn build_single_leaf_mpt_proof(key_hash: &[u8; 32], value: &[u8]) -> ([u8; 32], Vec<Vec<u8>>) {
    // Even-length 64-nibble leaf path: HP prefix 0x20 followed by 32 raw key_hash bytes.
    let mut hp = Vec::with_capacity(33);
    hp.push(0x20);
    hp.extend_from_slice(key_hash);
    let node = encode_rlp_list(&[encode_rlp_bytes(&hp), encode_rlp_bytes(value)]);
    let root = keccak256(&node);
    (root, vec![node])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keccak256_matches_ethereum_standard_vectors() {
        assert_eq!(
            hex::encode(keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        assert_eq!(
            hex::encode(keccak256(b"abc")),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        );
    }

    fn test_bls_keypair(seed: u8) -> (blst::min_pk::SecretKey, [u8; 48]) {
        let mut ikm = [0u8; 32];
        ikm[0] = seed;
        ikm[31] = seed.wrapping_mul(17).wrapping_add(1);
        let sk = blst::min_pk::SecretKey::key_gen(&ikm, &[]).expect("valid bls key_gen");
        let pk = sk.sk_to_pk().to_bytes();
        (sk, pk)
    }

    fn build_signed_settlement_fixture(
        arkhe_root: [u8; 32],
        execution: EthereumExecutionId,
        committee_size: usize,
        signers: usize,
    ) -> (EthereumSettlementProof, BeaconTrustAnchor) {
        let contract = [0x11; 20];
        let storage_key = [0x22; 32];

        let slot_rlp = encode_rlp_bytes(trim_leading_zeros(&arkhe_root));
        let (storage_hash, storage_proof) =
            build_single_leaf_mpt_proof(&keccak256(&storage_key), &slot_rlp);

        let account_rlp = encode_rlp_list(&[
            encode_rlp_bytes(&[]),
            encode_rlp_bytes(&[]),
            encode_rlp_bytes(&storage_hash),
            encode_rlp_bytes(&keccak256(&[])),
        ]);
        let (state_root, account_proof) =
            build_single_leaf_mpt_proof(&keccak256(&contract), &account_rlp);

        let exec_leaf = FinalizedExecutionHeader::execution_leaf(
            execution.number,
            &execution.hash,
            &state_root,
        );
        let exec_sibling = [0x33; 32];
        let beacon_block_root = sha256_pair(&exec_leaf, &exec_sibling);

        let finality_sibling = [0x66; 32];
        let attested_state_root = sha256_pair(&beacon_block_root, &finality_sibling);
        let attested_header = BeaconBlockHeader {
            slot: 9_000_064,
            proposer_index: 42,
            parent_root: [0x12; 32],
            state_root: attested_state_root,
            body_root: [0x34; 32],
        };

        let mut sks = Vec::with_capacity(committee_size);
        let mut pks = Vec::with_capacity(committee_size);
        for i in 0..committee_size {
            let (sk, pk) = test_bls_keypair((i as u8).wrapping_add(1));
            sks.push(sk);
            pks.push(pk);
        }

        let trust_anchor = BeaconTrustAnchor {
            genesis_validators_root: [0xaa; 32],
            fork_version: [0x04, 0x00, 0x00, 0x00],
            sync_committee_pubkeys: pks,
        };

        let mut bits = vec![0u8; committee_size.div_ceil(8)];
        let signing_root = trust_anchor.signing_root(&attested_header.hash_tree_root());
        let mut sigs = Vec::with_capacity(signers);
        for (i, sk) in sks.iter().enumerate().take(signers) {
            bits[i / 8] |= 1u8 << (i % 8);
            sigs.push(sk.sign(&signing_root, ETH_BLS_DST, &[]));
        }
        let sig_refs: Vec<&BlsSignature> = sigs.iter().collect();
        let agg_sig = blst::min_pk::AggregateSignature::aggregate(&sig_refs, true)
            .expect("aggregate signature")
            .to_signature()
            .to_bytes();

        let proof = EthereumSettlementProof {
            finalized_header: FinalizedExecutionHeader {
                slot: 9_000_000,
                beacon_block_root,
                execution_number: execution.number,
                execution_hash: execution.hash,
                state_root,
                attested_header,
                attested_participants: signers as u32,
                committee_size: committee_size as u32,
                sync_committee_bits: bits,
                sync_committee_signature: agg_sig,
                finality_branch: vec![finality_sibling],
                finality_leaf_index: 0,
                execution_branch: vec![exec_sibling],
                execution_leaf_index: 0,
            },
            storage_proof: EthStorageProof {
                address: contract,
                storage_key,
                storage_value: arkhe_root,
                account_proof,
                storage_hash,
                storage_proof,
            },
        };
        (proof, trust_anchor)
    }

    #[test]
    fn settlement_proof_verifies_bls_signature_ssz_branches_and_mpt_storage_proof() {
        let arkhe_root = [0x42; 32];
        let execution = EthereumExecutionId {
            number: 21_000_000,
            hash: [0xab; 32],
        };
        let (proof, trust_anchor) = build_signed_settlement_fixture(arkhe_root, execution, 9, 7);

        let digest = proof.verify(execution, &arkhe_root, &trust_anchor).unwrap();
        assert_eq!(digest, proof.digest());

        // Reject unpinned zero genesis validators root.
        let mut zero_genesis = trust_anchor.clone();
        zero_genesis.genesis_validators_root = [0u8; 32];
        assert_eq!(
            proof
                .verify(execution, &arkhe_root, &zero_genesis)
                .unwrap_err(),
            ChainError::EthereumProof("unpinned_genesis_validators_root")
        );

        // Reject forged proof with empty finality branch.
        let mut empty_finality = proof.clone();
        empty_finality.finalized_header.finality_branch.clear();
        assert_eq!(
            empty_finality
                .verify(execution, &arkhe_root, &trust_anchor)
                .unwrap_err(),
            ChainError::EthereumProof("empty_finality_branch")
        );

        // Reject forged proof with arbitrary beacon_block_root.
        let mut arbitrary_beacon = proof.clone();
        arbitrary_beacon.finalized_header.beacon_block_root = [0xfe; 32];
        assert_eq!(
            arbitrary_beacon
                .verify(execution, &arkhe_root, &trust_anchor)
                .unwrap_err(),
            ChainError::EthereumProof("finality_branch_mismatch")
        );

        // Reject forged proof with mismatched BLS aggregate signature (wrong committee / tampered root).
        let (rogue_proof, _) = build_signed_settlement_fixture(arkhe_root, execution, 9, 7);
        let mut wrong_anchor = trust_anchor.clone();
        wrong_anchor.fork_version = [0x05, 0x00, 0x00, 0x00];
        assert_eq!(
            rogue_proof
                .verify(execution, &arkhe_root, &wrong_anchor)
                .unwrap_err(),
            ChainError::EthereumProof("bls_signature_verification_failed")
        );

        // Reject insufficient sync committee quorum (< 2/3).
        let (low_quorum, low_anchor) = build_signed_settlement_fixture(arkhe_root, execution, 9, 5);
        assert_eq!(
            low_quorum
                .verify(execution, &arkhe_root, &low_anchor)
                .unwrap_err(),
            ChainError::EthereumProof("sync_committee_quorum_absent")
        );

        // Reject mismatched Arkhe state root.
        assert_eq!(
            proof
                .verify(execution, &[0x99; 32], &trust_anchor)
                .unwrap_err(),
            ChainError::EthereumProof("storage_value_mismatch")
        );
    }

    #[test]
    fn validate_rpc_endpoint_url_enforces_https_and_blocks_ssrf_targets() {
        for ok_url in [
            "https://rpc.example.com",
            "https://rpc.example.com:8545/v1",
            "http://127.0.0.1:8545",
            "http://localhost:8545/rpc",
            "http://[::1]:8545",
        ] {
            assert!(
                validate_rpc_endpoint_url(ok_url).is_ok(),
                "URL legítima deveria ser aceita: {ok_url}"
            );
        }

        for bad_url in [
            "",
            "   ",
            "ftp://rpc.example.com",
            "ftp://127.0.0.1:8545",
            "http://rpc.example.com",
            "http://10.0.0.1:8545",
            "https://10.0.0.1:8545",
            "https://10.0.0.1",
            "https://172.16.0.1:8545",
            "https://192.168.1.1:8545",
            "https://100.64.0.1:8545",
            "https://100.64.0.1",
            "https://[fc00::1]",
            "https://[fd00:ec2::254]",
            "https://metadata.google.internal",
            "https://user:pass@rpc.example.com",
            "http://user:pass@127.0.0.1:8545",
            "http://169.254.169.254/latest/meta-data",
            "https://169.254.169.254",
            "http://[fe80::1]:8545",
            "https://[fe80::1]:8545",
            "https://[fc00::1]:8545",
            "https://[fd00:ec2::254]:8545",
            "http://[::ffff:169.254.169.254]:8545",
            "https://[::ffff:10.0.0.1]:8545",
            "https://metadata.google.internal/computeMetadata/v1/",
            "http://127.0.0.1:8545/path\r\nX-Injected: 1",
        ] {
            assert_eq!(
                validate_rpc_endpoint_url(bad_url).unwrap_err(),
                ChainError::RpcUnavailable,
                "URL insegura deveria falhar fechado: {bad_url}"
            );
        }

        // SafeEgressResolver falha fechado em resolução para IPs privados/metadata.
        let resolver = arkhe_core::egress::SafeEgressResolver::new(true);
        for private_addr in [
            "10.0.0.1:443",
            "100.64.0.1:443",
            "[fc00::1]:443",
            "[fd00:ec2::254]:80",
        ] {
            assert!(
                resolver
                    .validate_addrs(vec![private_addr.parse().unwrap()])
                    .is_err(),
                "SafeEgressResolver deve bloquear {private_addr}"
            );
        }
    }

    #[test]
    fn post_json_with_config_rejects_unsafe_urls_redirects_and_oversized_bodies() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        // 1. Rejeita user:pass@ apontando para loopback sem abrir conexão.
        let userinfo_listener = TcpListener::bind("127.0.0.1:0").expect("bind userinfo");
        let userinfo_addr = userinfo_listener.local_addr().expect("userinfo addr");
        userinfo_listener
            .set_nonblocking(true)
            .expect("nonblocking");
        assert_eq!(
            post_json_with_config(
                &format!("http://user:pass@{userinfo_addr}/rpc"),
                "{}",
                None,
                None
            )
            .unwrap_err(),
            ChainError::RpcUnavailable
        );
        assert!(
            userinfo_listener.accept().is_err(),
            "URL com user:pass@ não pode abrir conexão TCP"
        );

        // 2. Rejeita URLs remotas sem TLS, CRLF, RFC1918/CGNAT/ULA e IPs/hosts link-local / metadados sem conectar.
        for bad_url in [
            "http://rpc.example.com",
            "https://user:pass@rpc.example.com",
            "https://10.0.0.1:8545",
            "https://10.0.0.1",
            "https://100.64.0.1:8545",
            "https://100.64.0.1",
            "https://[fc00::1]",
            "https://[fd00:ec2::254]",
            "https://metadata.google.internal",
            "http://169.254.169.254/latest/meta-data",
            "https://169.254.169.254",
            "http://[fe80::1]:8545",
            "https://[fc00::1]:8545",
            "https://[fd00:ec2::254]:8545",
            "http://[::ffff:169.254.169.254]:8545",
            "https://metadata.google.internal/computeMetadata/v1/",
            "http://127.0.0.1:8545/path\r\nX-Injected: 1",
            "ftp://127.0.0.1:8545",
        ] {
            let started = std::time::Instant::now();
            assert_eq!(
                post_json_with_config(bad_url, "{}", None, None).unwrap_err(),
                ChainError::RpcUnavailable,
                "post_json_with_config deve rejeitar URL insegura: {bad_url}"
            );
            assert!(
                started.elapsed() < std::time::Duration::from_secs(1),
                "rejeição de URL insegura deve ocorrer antes de I/O de rede: {bad_url}"
            );
        }

        // 2b. build_hardened_rpc_client aplica SafeEgressResolver (falha fechado em metadata).
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio rt");
        rt.block_on(async {
            let client =
                build_hardened_rpc_client(std::time::Duration::from_secs(2), None).unwrap();
            let started = std::time::Instant::now();
            assert!(
                client
                    .get("http://metadata.google.internal/")
                    .send()
                    .await
                    .is_err(),
                "build_hardened_rpc_client deve bloquear metadata.google.internal via SafeEgressResolver"
            );
            assert!(
                started.elapsed() < std::time::Duration::from_secs(1),
                "SafeEgressResolver deve rejeitar metadata imediatamente sem I/O"
            );
        });

        // 3. Rejeita redirect HTTP 302 sem seguir ou vazar Authorization/ApiKey.
        for auth in [
            RpcAuth::Bearer("segredo-bearer".to_string()),
            RpcAuth::ApiKey {
                header: "X-API-Key".to_string(),
                value: "segredo-apikey".to_string(),
            },
        ] {
            let evil_listener = TcpListener::bind("127.0.0.1:0").expect("bind evil");
            let evil_addr = evil_listener.local_addr().expect("evil addr");
            evil_listener.set_nonblocking(true).expect("nonblocking");
            let evil_hits = Arc::new(AtomicUsize::new(0));
            let evil_hits_bg = Arc::clone(&evil_hits);

            let redirect_listener = TcpListener::bind("127.0.0.1:0").expect("bind redirect");
            let redirect_addr = redirect_listener.local_addr().expect("redirect addr");
            let redirect_handle = std::thread::spawn(move || {
                if let Ok((mut stream, _)) = redirect_listener.accept() {
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf);
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://{evil_addr}/hijack\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
            });

            let err = post_json_with_config(
                &format!("http://{redirect_addr}/rpc"),
                "{}",
                Some(&auth),
                None,
            )
            .unwrap_err();
            redirect_handle.join().expect("join redirect");
            if evil_listener.accept().is_ok() {
                evil_hits_bg.fetch_add(1, Ordering::SeqCst);
            }
            assert_eq!(err, ChainError::RpcUnavailable);
            assert_eq!(
                evil_hits.load(Ordering::SeqCst),
                0,
                "redirect 302 não pode ser seguido nem vazar credenciais"
            );
        }

        // 4. Rejeita corpo maior que MAX_RPC_RESPONSE_BYTES (2 MiB) sem alocar sem limite.
        let big_listener = TcpListener::bind("127.0.0.1:0").expect("bind big");
        let big_addr = big_listener.local_addr().expect("big addr");
        let big_handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = big_listener.accept() {
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let total_len = MAX_RPC_RESPONSE_BYTES + 64;
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {total_len}\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(head.as_bytes());
                let chunk = vec![b' '; 64 * 1024];
                let mut remaining = total_len - 2;
                while remaining > 0 {
                    let n = remaining.min(chunk.len());
                    if stream.write_all(&chunk[..n]).is_err() {
                        break;
                    }
                    remaining -= n;
                }
                let _ = stream.write_all(b"{}");
                let _ = stream.flush();
            }
        });
        assert_eq!(
            post_json_with_config(&format!("http://{big_addr}/rpc"), "{}", None, None).unwrap_err(),
            ChainError::RpcUnavailable
        );
        let _ = big_handle.join();

        // 5. Aceita payload válido dentro do teto de 2 MiB (ex.: 1,5 MiB).
        let ok_listener = TcpListener::bind("127.0.0.1:0").expect("bind 1.5MiB");
        let ok_addr = ok_listener.local_addr().expect("1.5MiB addr");
        let ok_handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = ok_listener.accept() {
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let mut body = " ".repeat(1536 * 1024);
                body.push_str(r#"{"ok":true}"#);
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(body.as_bytes());
                let _ = stream.flush();
            }
        });
        let raw = post_json_with_config(&format!("http://{ok_addr}/rpc"), "{}", None, None)
            .expect("payload de 1,5 MiB deve ser aceito dentro do teto de 2 MiB");
        ok_handle.join().expect("join 1.5MiB");
        assert!(raw.ends_with(r#"{"ok":true}"#));

        // 6. Confirma que build_hardened_rpc_client usa SafeEgressResolver (fail-closed na resolução DNS).
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        rt.block_on(async {
            let client = build_hardened_rpc_client(DEFAULT_RPC_REQUEST_TIMEOUT, None)
                .expect("build_hardened_rpc_client deve construir cliente endurecido");
            let err = client
                .get("https://metadata.google.internal/computeMetadata/v1/")
                .send()
                .await
                .expect_err(
                    "build_hardened_rpc_client deve bloquear metadata via SafeEgressResolver",
                );
            assert!(
                format!("{err:?}").contains("bloqueado na resolução DNS"),
                "bloqueio de metadata deve partir de SafeEgressResolver (err={err:?})"
            );
        });
    }

    #[test]
    fn apply_w3c_trace_headers_to_reqwest_injects_and_preserves_explicit_headers() {
        use opentelemetry::trace::TracerProvider as _;
        use opentelemetry_sdk::propagation::TraceContextPropagator;
        use opentelemetry_sdk::trace::SdkTracerProvider;
        use std::collections::HashMap;
        use tracing_subscriber::layer::SubscriberExt;

        opentelemetry::global::set_text_map_propagator(TraceContextPropagator::new());
        let provider = SdkTracerProvider::builder().build();
        let subscriber = tracing_subscriber::registry().with(
            tracing_opentelemetry::layer().with_tracer(provider.tracer("ethereum-helper-w3c-test")),
        );

        let expected_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let expected_prefix = format!("00-{expected_trace_id}-");
        let expected_tracestate = "arkhe=ethereum-helper";
        let mut incoming = HashMap::new();
        incoming.insert(
            "traceparent".to_string(),
            format!("00-{expected_trace_id}-00f067aa0ba902b7-01"),
        );
        incoming.insert("tracestate".to_string(), expected_tracestate.to_string());

        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!("ethereum.helper.w3c");
            arkhe_telemetry::restore_parent(&span, &incoming);
            let _entered = span.enter();

            let http = reqwest::Client::new();
            let built = apply_w3c_trace_headers_to_reqwest(http.post("http://127.0.0.1:8545"))
                .build()
                .expect("construir requisição");
            let tp = built
                .headers()
                .get("traceparent")
                .and_then(|v| v.to_str().ok())
                .expect("traceparent deve ser injetado");
            assert!(tp.starts_with(&expected_prefix));
            assert_eq!(
                built
                    .headers()
                    .get("tracestate")
                    .and_then(|v| v.to_str().ok()),
                Some(expected_tracestate)
            );

            let explicit_tp = "00-11111111111111111111111111111111-2222222222222222-01";
            let captured = arkhe_telemetry::current_w3c_headers();
            let preserved = apply_captured_w3c_trace_headers_to_reqwest(
                http.post("http://127.0.0.1:8545")
                    .header("TraceParent", explicit_tp),
                &captured,
            )
            .build()
            .expect("construir requisição com traceparent explícito");
            let tp_values: Vec<&str> = preserved
                .headers()
                .get_all("traceparent")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .collect();
            assert_eq!(tp_values, vec![explicit_tp]);
            assert_eq!(
                preserved
                    .headers()
                    .get("tracestate")
                    .and_then(|v| v.to_str().ok()),
                Some(expected_tracestate)
            );
        });

        let _ = provider.shutdown();
    }
}

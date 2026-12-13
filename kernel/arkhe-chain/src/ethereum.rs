use arkhe_verify_core::anchor_attestation::{AnchorTrustPolicy, AnchorWitnessSignature};
use arkhe_verify_core::release_keyset::{
    admit_with_domain, message_with_domain, DelegateSignature,
};
use sha2::{Digest, Sha256};

use crate::error::ChainError;
use crate::tx::BlockHeader;

/// Domain of a citation from a sealed Arkhe block to an Ethereum execution block.
pub const ETH_LINK_DOMAIN: &[u8] = b"AKG:ETH:LINK:v1\0";
/// Domain for witness signatures over a finalized Ethereum execution header checkpoint.
pub const ETH_FINALIZED_HEADER_DOMAIN: &[u8] = b"AKG:ETH:HEADER:v1\0";
/// Domain for canonical finalized execution header leaf hashing.
const ETH_EXEC_LEAF_DOMAIN: &[u8] = b"AKG:ETH:EXEC:v1\0";
/// Domain for persisted Ethereum settlement proof digests.
const ETH_PROOF_DIGEST_DOMAIN: &[u8] = b"AKG:ETH:PROOF:v1\0";
/// Maximum number of witness signatures accepted on a finalized execution header.
const MAX_HEADER_WITNESS_SIGNATURES: usize = 64;

/// Maximum SSZ finality Merkle branch depth accepted during light-client verification.
pub const MAX_FINALITY_BRANCH_DEPTH: usize = 64;
/// Maximum Ethereum Merkle-Patricia Trie proof depth accepted during storage proof verification.
pub const MAX_MPT_DEPTH: usize = 64;
/// Maximum byte length of a single RLP-encoded MPT node.
pub const MAX_MPT_NODE_BYTES: usize = 8 * 1024;

/// Authentication header configuration for HTTP/HTTPS JSON-RPC endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcAuth {
    Bearer(String),
    ApiKey { header: String, value: String },
}

impl RpcAuth {
    fn format_header_line(&self) -> Result<String, ChainError> {
        let (name, value) = match self {
            Self::Bearer(token) => {
                if token.is_empty()
                    || token.contains('\r')
                    || token.contains('\n')
                    || token.contains('\0')
                {
                    return Err(ChainError::RpcAuth);
                }
                ("Authorization", format!("Bearer {token}"))
            }
            Self::ApiKey { header, value } => {
                if header.is_empty()
                    || value.is_empty()
                    || header.contains('\r')
                    || header.contains('\n')
                    || header.contains(':')
                    || value.contains('\r')
                    || value.contains('\n')
                {
                    return Err(ChainError::RpcAuth);
                }
                (header.as_str(), value.clone())
            }
        };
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

/// Witness-signed finalized execution header checkpoint attesting an Ethereum `state_root`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalizedExecutionHeader {
    pub slot: u64,
    pub beacon_block_root: [u8; 32],
    pub execution_number: u64,
    pub execution_hash: [u8; 32],
    pub state_root: [u8; 32],
    /// k-of-n Ed25519 witness signatures over `signing_digest()` verified via `AnchorTrustPolicy`.
    pub witness_signatures: Vec<AnchorWitnessSignature>,
    /// SHA-256 SSZ Merkle branch from the execution payload leaf to `beacon_block_root`.
    pub finality_branch: Vec<[u8; 32]>,
    pub finality_leaf_index: u64,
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

    /// Canonical BLAKE3 digest of the finalized header checkpoint signed by witnesses.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(ETH_FINALIZED_HEADER_DOMAIN);
        hasher.update(&self.slot.to_be_bytes());
        hasher.update(&self.beacon_block_root);
        hasher.update(&self.execution_number.to_be_bytes());
        hasher.update(&self.execution_hash);
        hasher.update(&self.state_root);
        *hasher.finalize().as_bytes()
    }

    /// Exact message bytes signed by each Ed25519 witness for this finalized header checkpoint.
    pub fn witness_signing_message(&self) -> Vec<u8> {
        message_with_domain(ETH_FINALIZED_HEADER_DOMAIN, &self.signing_digest())
    }

    pub fn verify(
        &self,
        execution: EthereumExecutionId,
        trust: &AnchorTrustPolicy,
    ) -> Result<(), ChainError> {
        if self.slot == 0
            || self.beacon_block_root == [0u8; 32]
            || self.execution_hash == [0u8; 32]
            || self.state_root == [0u8; 32]
        {
            return Err(ChainError::EthereumProof("zero_finalized_header_field"));
        }
        if self.execution_number != execution.number || self.execution_hash != execution.hash {
            return Err(ChainError::EthereumConflict);
        }
        if self.finality_branch.len() > MAX_FINALITY_BRANCH_DEPTH {
            return Err(ChainError::EthereumProof("finality_branch_too_deep"));
        }
        let mut current = Self::execution_leaf(
            self.execution_number,
            &self.execution_hash,
            &self.state_root,
        );
        let mut idx = self.finality_leaf_index;
        for sibling in &self.finality_branch {
            let mut hasher = Sha256::new();
            if idx & 1 == 0 {
                hasher.update(current);
                hasher.update(sibling);
            } else {
                hasher.update(sibling);
                hasher.update(current);
            }
            current = hasher.finalize().into();
            idx >>= 1;
        }
        if idx != 0 || current != self.beacon_block_root {
            return Err(ChainError::EthereumProof("finality_branch_mismatch"));
        }
        if self.witness_signatures.len() > MAX_HEADER_WITNESS_SIGNATURES {
            return Err(ChainError::EthereumProof("witness_quorum_rejected"));
        }
        let mut delegates = Vec::with_capacity(self.witness_signatures.len());
        for witness in &self.witness_signatures {
            let pk_hex = witness
                .public_key_hex
                .strip_prefix("0x")
                .unwrap_or(&witness.public_key_hex);
            let pk_bytes = hex::decode(pk_hex)
                .map_err(|_| ChainError::EthereumProof("witness_signature_malformed"))?;
            let public_key: [u8; 32] = pk_bytes
                .try_into()
                .map_err(|_| ChainError::EthereumProof("witness_signature_malformed"))?;
            let sig_hex = witness
                .signature_hex
                .strip_prefix("0x")
                .unwrap_or(&witness.signature_hex);
            let sig_bytes = hex::decode(sig_hex)
                .map_err(|_| ChainError::EthereumProof("witness_signature_malformed"))?;
            let signature: [u8; 64] = sig_bytes
                .try_into()
                .map_err(|_| ChainError::EthereumProof("witness_signature_malformed"))?;
            delegates.push(DelegateSignature {
                public_key,
                signature,
            });
        }
        let signing_digest = self.signing_digest();
        admit_with_domain(
            ETH_FINALIZED_HEADER_DOMAIN,
            &signing_digest,
            &trust.witness_public_keys,
            trust.witness_threshold,
            &delegates,
        )
        .map_err(|reason| match reason {
            "threshold" => ChainError::EthereumProof("witness_quorum_absent"),
            "keyset" => ChainError::EthereumProof("invalid_witness_policy"),
            "signature" => ChainError::EthereumProof("witness_signature_invalid"),
            _ => ChainError::EthereumProof("witness_quorum_rejected"),
        })?;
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
        trust: &AnchorTrustPolicy,
    ) -> Result<[u8; 32], ChainError> {
        self.finalized_header.verify(execution, trust)?;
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
        let sig_arr = h
            .get("witnessSignatures")
            .or_else(|| h.get("witness_signatures"))
            .and_then(|v| v.as_array())
            .ok_or(ChainError::EthereumProof("missing_witness_signatures"))?;
        if sig_arr.len() > MAX_HEADER_WITNESS_SIGNATURES {
            return Err(ChainError::EthereumProof("witness_quorum_rejected"));
        }
        let mut witness_signatures = Vec::with_capacity(sig_arr.len());
        for item in sig_arr {
            let public_key_hex = item
                .get("publicKeyHex")
                .or_else(|| item.get("public_key_hex"))
                .and_then(|v| v.as_str())
                .ok_or(ChainError::EthereumProof("witness_signature_malformed"))?
                .to_string();
            let signature_hex = item
                .get("signatureHex")
                .or_else(|| item.get("signature_hex"))
                .and_then(|v| v.as_str())
                .ok_or(ChainError::EthereumProof("witness_signature_malformed"))?
                .to_string();
            witness_signatures.push(AnchorWitnessSignature {
                public_key_hex,
                signature_hex,
            });
        }
        let finality_leaf_index = h
            .get("finalityLeafIndex")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let branch_arr = h
            .get("finalityBranch")
            .and_then(|v| v.as_array())
            .ok_or(ChainError::EthereumProof("invalid_finalized_header"))?;
        if branch_arr.len() > MAX_FINALITY_BRANCH_DEPTH {
            return Err(ChainError::EthereumProof("finality_branch_too_deep"));
        }
        let mut finality_branch = Vec::with_capacity(branch_arr.len());
        for item in branch_arr {
            let s = item
                .as_str()
                .ok_or(ChainError::EthereumProof("invalid_finalized_header"))?;
            finality_branch.push(parse_hex_bytes32(s)?);
        }

        let storage_proof = self.get_proof(contract, storage_key, link.execution_number)?;
        Ok(Some(EthereumSettlementProof {
            finalized_header: FinalizedExecutionHeader {
                slot,
                beacon_block_root,
                execution_number,
                execution_hash,
                state_root,
                witness_signatures,
                finality_branch,
                finality_leaf_index,
            },
            storage_proof,
        }))
    }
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
    let (secure, rest) = if let Some(rest) = endpoint.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = endpoint.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err(ChainError::RpcUnavailable);
    };
    let auth_header = match auth {
        Some(cfg) => cfg.format_header_line()?,
        None => String::new(),
    };
    let (host_port, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (host, port) = host_port
        .split_once(':')
        .unwrap_or((host_port, if secure { "443" } else { "80" }));
    let port: u16 = port.parse().map_err(|_| ChainError::RpcUnavailable)?;
    let mut stream =
        std::net::TcpStream::connect((host, port)).map_err(|_| ChainError::RpcUnavailable)?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .map_err(|_| ChainError::RpcTimeout)?;
    stream
        .set_write_timeout(Some(std::time::Duration::from_secs(5)))
        .map_err(|_| ChainError::RpcTimeout)?;
    let request = format!(
        "POST /{path} HTTP/1.1\r\nHost: {host_port}\r\n{auth_header}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let raw = if secure {
        let mut builder = native_tls::TlsConnector::builder();
        if let Some(ca_bytes) = custom_root_ca_pem {
            let cert = native_tls::Certificate::from_pem(ca_bytes)
                .or_else(|_| native_tls::Certificate::from_der(ca_bytes))
                .map_err(|_| ChainError::RpcAuth)?;
            builder.add_root_certificate(cert);
        }
        let connector = builder.build().map_err(|_| ChainError::RpcUnavailable)?;
        let mut tls = connector
            .connect(host, stream)
            .map_err(|_| ChainError::RpcUnavailable)?;
        read_response(&mut tls, &request)?
    } else {
        read_response(&mut stream, &request)?
    };
    String::from_utf8(raw).map_err(|_| ChainError::RpcUnavailable)
}

const RPC_BODY_LIMIT: usize = 1024 * 1024;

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
        if buf.len() + read > RPC_BODY_LIMIT {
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
        Some(len) if payload.len() >= len => Ok(Some(payload[..len].to_vec())),
        Some(_) => Ok(None),
        None => Ok(None),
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
        if payload.len() < len {
            return Err(ChainError::RpcUnavailable);
        }
        return Ok(payload[..len].to_vec());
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
        if size > RPC_BODY_LIMIT {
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
        if out.len() + size > RPC_BODY_LIMIT {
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

    #[test]
    fn settlement_proof_verifies_witness_signed_header_and_mpt_storage_proof() {
        use ed25519_dalek::{Signer, SigningKey};

        let w1 = SigningKey::from_bytes(&[11u8; 32]);
        let w2 = SigningKey::from_bytes(&[22u8; 32]);
        let w3 = SigningKey::from_bytes(&[33u8; 32]);
        let rogue = SigningKey::from_bytes(&[99u8; 32]);
        let trust = AnchorTrustPolicy {
            witness_public_keys: vec![
                w1.verifying_key().to_bytes(),
                w2.verifying_key().to_bytes(),
                w3.verifying_key().to_bytes(),
            ],
            witness_threshold: 2,
            pinned_tsa_root_certs_der_hex: Vec::new(),
            allow_rekor: false,
        };

        let arkhe_root = [0x42; 32];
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

        let execution = EthereumExecutionId {
            number: 21_000_000,
            hash: [0xab; 32],
        };
        let exec_leaf = FinalizedExecutionHeader::execution_leaf(
            execution.number,
            &execution.hash,
            &state_root,
        );
        let sibling = [0x33; 32];
        let mut hasher = Sha256::new();
        hasher.update(exec_leaf);
        hasher.update(sibling);
        let beacon_block_root: [u8; 32] = hasher.finalize().into();

        let mut finalized_header = FinalizedExecutionHeader {
            slot: 9_000_000,
            beacon_block_root,
            execution_number: execution.number,
            execution_hash: execution.hash,
            state_root,
            witness_signatures: Vec::new(),
            finality_branch: vec![sibling],
            finality_leaf_index: 0,
        };
        let msg = finalized_header.witness_signing_message();
        finalized_header.witness_signatures = vec![
            AnchorWitnessSignature {
                public_key_hex: hex::encode(w1.verifying_key().to_bytes()),
                signature_hex: hex::encode(w1.sign(&msg).to_bytes()),
            },
            AnchorWitnessSignature {
                public_key_hex: hex::encode(w2.verifying_key().to_bytes()),
                signature_hex: hex::encode(w2.sign(&msg).to_bytes()),
            },
        ];

        let proof = EthereumSettlementProof {
            finalized_header,
            storage_proof: EthStorageProof {
                address: contract,
                storage_key,
                storage_value: arkhe_root,
                account_proof,
                storage_hash,
                storage_proof,
            },
        };

        let digest = proof.verify(execution, &arkhe_root, &trust).unwrap();
        assert_eq!(digest, proof.digest());

        // Reject unsigned header even when MPT storage proof is internally consistent.
        let mut unsigned = proof.clone();
        unsigned.finalized_header.witness_signatures.clear();
        assert_eq!(
            unsigned.verify(execution, &arkhe_root, &trust).unwrap_err(),
            ChainError::EthereumProof("witness_quorum_absent")
        );

        // Reject below-threshold witness quorum (1-of-3).
        let mut low_quorum = proof.clone();
        low_quorum.finalized_header.witness_signatures.pop();
        assert_eq!(
            low_quorum
                .verify(execution, &arkhe_root, &trust)
                .unwrap_err(),
            ChainError::EthereumProof("witness_quorum_absent")
        );

        // Reject self-signed header from an unpinned rogue witness key.
        let mut rogue_signed = proof.clone();
        rogue_signed.finalized_header.witness_signatures = vec![
            AnchorWitnessSignature {
                public_key_hex: hex::encode(w1.verifying_key().to_bytes()),
                signature_hex: hex::encode(w1.sign(&msg).to_bytes()),
            },
            AnchorWitnessSignature {
                public_key_hex: hex::encode(rogue.verifying_key().to_bytes()),
                signature_hex: hex::encode(rogue.sign(&msg).to_bytes()),
            },
        ];
        assert_eq!(
            rogue_signed
                .verify(execution, &arkhe_root, &trust)
                .unwrap_err(),
            ChainError::EthereumProof("witness_signature_invalid")
        );

        // Reject mismatched Arkhe state root.
        assert_eq!(
            proof.verify(execution, &[0x99; 32], &trust).unwrap_err(),
            ChainError::EthereumProof("storage_value_mismatch")
        );
    }
}

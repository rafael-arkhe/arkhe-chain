#![cfg(feature = "evm-anchor")]

use arkhe_core::{evidence::EvidenceCommitter, Digest32};
use arkhe_mmr::PROFILE_DIGEST_HEX;
use arkhe_wormgraph::{
    anchor::{
        decode_checkpoint_record, encode_anchor_checkpoint_call, encode_get_checkpoint_call,
        EvmAnchorSubmission, EvmAnchorTransport, EvmCheckpointAnchor, OnChainCheckpointRecord,
    },
    build_canonical_envelope,
    episodic::{
        EpisodicReceiptMetadata, EpisodicReceiptQuery, EpisodicReceiptReader, EpisodicReceiptStore,
        OnChainAnchorRef,
    },
    regenerate::{anchor_checkpoint, rebuild, AnchorError, CheckpointAnchor, CheckpointBinding},
    WormGraph,
};
use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

#[derive(Default)]
struct InMemoryEvmContract {
    records: RwLock<HashMap<(String, String, u64), OnChainCheckpointRecord>>,
    latest_leaf: RwLock<HashMap<(String, String), u64>>,
    tx_counter: RwLock<u64>,
}

#[async_trait]
impl EvmAnchorTransport for InMemoryEvmContract {
    async fn fetch_checkpoint(
        &self,
        tenant_id: &str,
        stream_id: &str,
        leaf_count: u64,
    ) -> Result<Option<OnChainCheckpointRecord>, AnchorError> {
        Ok(self
            .records
            .read()
            .await
            .get(&(tenant_id.to_string(), stream_id.to_string(), leaf_count))
            .cloned())
    }

    async fn submit_checkpoint(
        &self,
        binding: &CheckpointBinding,
        action_gate_receipt_hash: Digest32,
    ) -> Result<EvmAnchorSubmission, AnchorError> {
        let stream_key = (binding.tenant_id.clone(), binding.stream_id.clone());
        let mut latest = self.latest_leaf.write().await;
        let current = latest.get(&stream_key).copied().unwrap_or(0);
        if binding.leaf_count < current {
            return Err(AnchorError(format!(
                "non-monotonic leaf_count: provided {}, current {}",
                binding.leaf_count, current
            )));
        }
        let mut records = self.records.write().await;
        let rec_key = (
            binding.tenant_id.clone(),
            binding.stream_id.clone(),
            binding.leaf_count,
        );
        if let Some(existing) = records.get(&rec_key) {
            if existing.mmr_root == binding.root && existing.mmr_size == binding.mmr_size {
                return Ok(EvmAnchorSubmission {
                    tx_hash: format!("0x{:064x}", 0u64),
                    block_number: Some(1),
                    newly_anchored: false,
                });
            }
            return Err(AnchorError("conflicting checkpoint replay".into()));
        }

        let mut counter = self.tx_counter.write().await;
        *counter += 1;
        let block_num = *counter;
        let tx_hash = format!("0x{:064x}", block_num);

        records.insert(
            rec_key,
            OnChainCheckpointRecord {
                leaf_count: binding.leaf_count,
                mmr_size: binding.mmr_size,
                mmr_root: binding.root,
                profile_digest: binding.profile_digest,
                covered_up_to: binding.covered_up_to,
                action_gate_receipt_hash,
                anchored_at: 1_700_000_000 + block_num,
                submitter: [0x11u8; 20],
            },
        );
        latest.insert(stream_key, binding.leaf_count);

        Ok(EvmAnchorSubmission {
            tx_hash,
            block_number: Some(block_num),
            newly_anchored: true,
        })
    }
}

fn digest_from_hex(hex_str: &str) -> Digest32 {
    let raw = hex::decode(hex_str).expect("valid hex");
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Digest32(out)
}

fn leaf(n: u8) -> Digest32 {
    let mut bytes = [0u8; 32];
    bytes[31] = n;
    Digest32(bytes)
}

fn sample_binding(count: u8) -> CheckpointBinding {
    let hashes: Vec<Digest32> = (1..=count).map(leaf).collect();
    let snapshot = rebuild(&hashes).expect("valid MMR rebuild");
    CheckpointBinding {
        tenant_id: "tenant-stage1".into(),
        stream_id: "wormgraph".into(),
        leaf_count: snapshot.leaf_count,
        mmr_size: snapshot.mmr_size,
        root: snapshot.root,
        peaks: snapshot.peaks,
        profile_digest: digest_from_hex(PROFILE_DIGEST_HEX),
        covered_up_to: leaf(count),
    }
}

#[tokio::test]
async fn evm_checkpoint_anchor_verifies_matching_root_and_rejects_mismatch() {
    let contract = Arc::new(InMemoryEvmContract::default());
    let anchor = EvmCheckpointAnchor::with_transport(contract);
    let binding = sample_binding(5);
    let receipt_hash = leaf(0xAA);

    // Antes de ancorar on-chain, verify deve falhar (fail-closed).
    let missing_err = anchor
        .verify(&binding)
        .await
        .expect_err("unanchored checkpoint must be rejected");
    assert!(missing_err.0.contains("on-chain checkpoint missing"));

    // Submete o checkpoint e verifica por meio da função genérica anchor_checkpoint (CheckpointAnchor).
    let submission = anchor
        .submit(&binding, receipt_hash)
        .await
        .expect("submit must succeed");
    assert!(submission.newly_anchored);
    assert!(submission.tx_hash.starts_with("0x"));

    let anchored = anchor_checkpoint(binding.clone(), &anchor)
        .await
        .expect("matching on-chain checkpoint must verify");
    assert_eq!(anchored.binding().root, binding.root);

    // Muta a raiz MMR no CheckpointBinding: EvmCheckpointAnchor deve rejeitar.
    let mut tampered = binding.clone();
    tampered.root.0[0] ^= 0xFF;
    let mismatch_err = anchor
        .verify(&tampered)
        .await
        .expect_err("mismatched mmr_root must be rejected");
    assert!(mismatch_err.0.contains("mmr_root mismatch"));

    // Muta covered_up_to: também deve rejeitar.
    let mut tampered_covered = binding.clone();
    tampered_covered.covered_up_to.0[0] ^= 0x01;
    let covered_err = anchor
        .verify(&tampered_covered)
        .await
        .expect_err("mismatched covered_up_to must be rejected");
    assert!(covered_err.0.contains("covered_up_to mismatch"));
}

#[test]
fn abi_encoding_and_decoding_matches_wormgraph_receipt_anchor_layout() {
    let binding = sample_binding(3);
    let receipt_hash = leaf(0xBB);

    let anchor_call = encode_anchor_checkpoint_call(&binding, receipt_hash);
    assert_eq!(anchor_call.len(), 4 + 32 * 8);

    let get_call = encode_get_checkpoint_call(&binding.tenant_id, &binding.stream_id, 3);
    assert_eq!(get_call.len(), 4 + 32 * 3);

    // Monta retorno ABI sintético de 8 palavras (256 bytes) para CheckpointRecord.
    let mut raw = vec![0u8; 32 * 8];
    raw[24..32].copy_from_slice(&binding.leaf_count.to_be_bytes());
    raw[32 + 24..64].copy_from_slice(&binding.mmr_size.to_be_bytes());
    raw[64..96].copy_from_slice(&binding.root.0);
    raw[96..128].copy_from_slice(&binding.profile_digest.0);
    raw[128..160].copy_from_slice(&binding.covered_up_to.0);
    raw[160..192].copy_from_slice(&receipt_hash.0);
    raw[192 + 24..224].copy_from_slice(&1_700_000_042u64.to_be_bytes());
    raw[224 + 12..256].copy_from_slice(&[0x42u8; 20]);

    let decoded = decode_checkpoint_record(&raw).expect("valid 256-byte ABI tuple");
    assert_eq!(decoded.leaf_count, binding.leaf_count);
    assert_eq!(decoded.mmr_size, binding.mmr_size);
    assert_eq!(decoded.mmr_root, binding.root);
    assert_eq!(decoded.profile_digest, binding.profile_digest);
    assert_eq!(decoded.covered_up_to, binding.covered_up_to);
    assert_eq!(decoded.action_gate_receipt_hash, receipt_hash);
    assert_eq!(decoded.anchored_at, 1_700_000_042);
    assert_eq!(decoded.submitter, [0x42u8; 20]);
}

#[tokio::test]
async fn wormgraph_episodic_read_api_filters_by_goal_anchor_parent_and_finality() {
    let graph = Arc::new(WormGraph::new_strict());
    let episodic = EpisodicReceiptStore::new(Arc::clone(&graph));

    let parent_env = build_canonical_envelope("ParentEvent", leaf(0x01), leaf(0x01), None, vec![]);
    let parent_hash = graph
        .append_verified(parent_env)
        .await
        .expect("append parent receipt");

    let anchored_env = build_canonical_envelope(
        "ActionGateReceipt",
        leaf(0x10),
        leaf(0x02),
        None,
        vec![parent_hash],
    );
    let anchored_hash = graph
        .append_verified(anchored_env)
        .await
        .expect("append anchored receipt");
    episodic
        .index_metadata(
            anchored_hash,
            EpisodicReceiptMetadata {
                goal: Some("VIABILITY".into()),
                anchor_state: Some("CRITICAL_STRESS".into()),
                action: Some("SHED_LIGHT_LOAD".into()),
                outcome: Some("APPROVED".into()),
            },
        )
        .expect("index anchored metadata");

    let (proof, mmr_root, mmr_leaf_count) = graph
        .generate_proof_for_record(anchored_hash)
        .expect("generate inclusion proof");
    graph
        .mark_onchain_anchored(
            anchored_hash,
            OnChainAnchorRef {
                mmr_leaf_count,
                mmr_root,
                action_gate_receipt_hash: Some(leaf(0xDD)),
                evm_tx_hash: format!("0x{:064x}", 7u64),
                evm_block_number: Some(42),
            },
            &proof,
        )
        .await
        .expect("mark anchored with valid MMR inclusion proof");

    // Segundo recibo ainda não ancorado on-chain (simulando atraso do worker EVM).
    let pending_env = build_canonical_envelope(
        "ActionGateReceipt",
        leaf(0x11),
        leaf(0x03),
        None,
        vec![parent_hash],
    );
    let pending_hash = graph
        .append_verified(pending_env)
        .await
        .expect("append pending receipt");
    episodic
        .index_metadata(
            pending_hash,
            EpisodicReceiptMetadata {
                goal: Some("VIABILITY".into()),
                anchor_state: Some("CRITICAL_STRESS".into()),
                action: Some("SCALE_UP_RESOURCES".into()),
                outcome: Some("APPROVED".into()),
            },
        )
        .expect("index pending metadata");

    // Consulta estrita (require_onchain_finality = true) retorna apenas o recibo ancorado.
    let strict = episodic
        .query_receipts(&EpisodicReceiptQuery {
            goal: Some("VIABILITY".into()),
            anchor_state: Some("CRITICAL_STRESS".into()),
            causal_parent: Some(parent_hash),
            require_onchain_finality: true,
            limit: 10,
        })
        .await
        .expect("strict query");
    assert_eq!(strict.len(), 1);
    assert_eq!(strict[0].record_hash, anchored_hash.to_hex());
    assert!(strict[0].is_onchain_finalized());

    // Consulta não estrita inclui ambos.
    let relaxed = episodic
        .query_receipts(&EpisodicReceiptQuery {
            goal: Some("VIABILITY".into()),
            anchor_state: Some("CRITICAL_STRESS".into()),
            causal_parent: Some(parent_hash),
            require_onchain_finality: false,
            limit: 10,
        })
        .await
        .expect("relaxed query");
    assert_eq!(relaxed.len(), 2);
}

#[tokio::test]
async fn live_anvil_json_rpc_anchor_and_verify_roundtrip() {
    let (Ok(rpc_url), Ok(contract_addr), Ok(submitter_addr)) = (
        std::env::var("ARKHE_EVM_ANCHOR_RPC_URL"),
        std::env::var("ARKHE_EVM_ANCHOR_CONTRACT"),
        std::env::var("ARKHE_EVM_ANCHOR_SUBMITTER"),
    ) else {
        // Executa apenas quando um nó Anvil local está configurado via variáveis de ambiente.
        return;
    };

    let config = arkhe_wormgraph::anchor::EvmAnchorConfig::new(rpc_url, &contract_addr)
        .expect("valid contract address")
        .with_submitter(&submitter_addr)
        .expect("valid submitter address");
    let anchor = EvmCheckpointAnchor::new_json_rpc(config).expect("json rpc anchor");

    let binding = sample_binding(3);
    let receipt_hash = leaf(0xCC);

    let sub = anchor
        .submit(&binding, receipt_hash)
        .await
        .expect("anchorCheckpoint tx must succeed on Anvil");
    assert!(sub.newly_anchored);
    assert!(sub.tx_hash.starts_with("0x"));

    // Verifica via trait CheckpointAnchor lendo de volta via eth_call (getCheckpoint).
    let verified = anchor_checkpoint(binding.clone(), &anchor)
        .await
        .expect("on-chain checkpoint must verify via eth_call");
    assert_eq!(verified.binding().root, binding.root);

    // Raiz adulterada deve falhar contra o contrato real no Anvil.
    let mut tampered = binding.clone();
    tampered.root.0[0] ^= 0xAA;
    let err = anchor
        .verify(&tampered)
        .await
        .expect_err("tampered root must be rejected against live Anvil contract");
    assert!(err.0.contains("mmr_root mismatch"));
}

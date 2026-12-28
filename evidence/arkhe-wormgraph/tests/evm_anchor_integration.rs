#![cfg(feature = "evm-anchor")]

use arkhe_core::Digest32;
use arkhe_mmr::PROFILE_DIGEST_HEX;
use arkhe_wormgraph::{
    anchor::{
        decode_checkpoint_record, encode_anchor_checkpoint_call, encode_get_checkpoint_call,
        EvmAnchorSubmission, EvmAnchorTransport, EvmCheckpointAnchor, OnChainCheckpointRecord,
    },
    episodic::{
        EpisodicReceiptIndex, EpisodicReceiptMetadata, EpisodicReceiptQuery, EpisodicReceiptReader,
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
    use arkhe_core::evidence::EvidenceCommitter;
    use std::sync::Arc;

    let graph = Arc::new(WormGraph::new());
    let index = EpisodicReceiptIndex::new(Arc::clone(&graph));

    let parent_env =
        WormGraph::build_canonical_envelope("WorkIntent", leaf(0x01), leaf(0x02), None, vec![]);
    let parent_hash = graph
        .append_verified(parent_env)
        .await
        .expect("append parent");

    let anchored_env = WormGraph::build_canonical_envelope(
        "ActionGateReceipt",
        leaf(0x10),
        leaf(0x12),
        None,
        vec![parent_hash],
    );
    let anchored_hash = index
        .append_and_index(
            anchored_env,
            EpisodicReceiptMetadata {
                goal: Some("VIABILITY".into()),
                anchor_state: Some("CRITICAL_STRESS".into()),
                action: Some("SHED_LIGHT_LOAD".into()),
                outcome: Some("APPROVED".into()),
                ..EpisodicReceiptMetadata::default()
            },
        )
        .await
        .expect("append anchored receipt");

    let mmr_root = graph.mmr_root().await;
    let mmr_leaf_count = graph.mmr_len().await as u64;
    let inclusion_proof = graph
        .generate_inclusion_proof(anchored_hash)
        .await
        .expect("inclusion proof");

    graph
        .mark_onchain_anchored(
            anchored_hash,
            OnChainAnchorRef {
                mmr_leaf_count,
                mmr_root,
                action_gate_receipt_hash: Some(leaf(0xDD)),
                evm_tx_hash: format!("0x{:064x}", 7u64),
                evm_block_number: Some(42),
                inclusion_proof: Some(inclusion_proof),
            },
        )
        .await
        .expect("mark anchored");

    // Segundo recibo ainda não ancorado on-chain (simulando atraso do worker EVM).
    let pending_env = WormGraph::build_canonical_envelope(
        "ActionGateReceipt",
        leaf(0x11),
        leaf(0x13),
        None,
        vec![parent_hash],
    );
    index
        .append_and_index(
            pending_env,
            EpisodicReceiptMetadata {
                goal: Some("VIABILITY".into()),
                anchor_state: Some("CRITICAL_STRESS".into()),
                action: Some("SCALE_UP_RESOURCES".into()),
                outcome: Some("APPROVED".into()),
                ..EpisodicReceiptMetadata::default()
            },
        )
        .await
        .expect("append pending receipt");

    // Consulta estrita (require_onchain_finality = true) retorna apenas o recibo ancorado.
    let strict = index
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
    let relaxed = index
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

fn assert_rejects_unknown_field<T>(valid: &T, label: &str)
where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let mut value =
        serde_json::to_value(valid).unwrap_or_else(|e| panic!("falha ao serializar {label}: {e}"));
    let roundtrip: T = serde_json::from_value(value.clone())
        .unwrap_or_else(|e| panic!("JSON válido de {label} deve deserializar: {e}"));
    assert_eq!(roundtrip, *valid, "roundtrip JSON divergente para {label}");

    value
        .as_object_mut()
        .unwrap_or_else(|| panic!("{label} deve serializar como objeto JSON"))
        .insert(
            "injected_unknown_field".to_string(),
            serde_json::json!(true),
        );

    let err = serde_json::from_value::<T>(value).expect_err(&format!(
        "{label} deve rejeitar campo JSON desconhecido (F0.1)"
    ));
    assert!(
        err.to_string().contains("unknown field"),
        "erro inesperado para {label}: {err}"
    );
}

#[test]
fn anchor_and_identity_types_reject_unknown_fields() {
    use arkhe_wormgraph::anchor::EvmAnchorConfig;
    use arkhe_wormgraph::cosmwasm_anchor::{
        AxelarTrustBounds, CosmWasmAnchorConfig, CosmWasmAnchorState, CosmWasmAnchoredReceipt,
        ExpectedJunoReceipt,
    };
    use arkhe_wormgraph::identity::{IdentityNode, SocialProof, SocialProvider, ThurinRecord};

    let trust_bounds = AxelarTrustBounds::canonical("axelar-dojo-1");
    assert_rejects_unknown_field(&trust_bounds, "AxelarTrustBounds");

    let cosmwasm_cfg = CosmWasmAnchorConfig::new(
        "https://lcd.juno.example",
        "juno-1",
        "juno1contract000000000000000000000000000000",
        "axelar-dojo-1",
    )
    .expect("CosmWasmAnchorConfig válido");
    assert_rejects_unknown_field(&cosmwasm_cfg, "CosmWasmAnchorConfig");

    let cosmwasm_receipt = CosmWasmAnchoredReceipt {
        source_chain: "arbitrum".to_string(),
        receipt_hash: "0x1111".to_string(),
        parent_hash: "0x0000".to_string(),
        sequence: 1,
        mmr_root: "0x2222".to_string(),
        emitter_address: "0x3333".to_string(),
        timestamp: 1_700_000_000,
        anchored_at: 1_700_000_010,
        signature: "0x4444".to_string(),
        model_id: Some("model-v1".to_string()),
        chat_seed: Some("seed-1".to_string()),
        axelar_source_address: Some("0x5555".to_string()),
    };
    assert_rejects_unknown_field(&cosmwasm_receipt, "CosmWasmAnchoredReceipt");

    let cosmwasm_state = CosmWasmAnchorState {
        sequence: 7,
        latest_receipt_hash: "0xaaaa".to_string(),
        mmr_root: "0xbbbb".to_string(),
        max_peak_height: 3,
    };
    assert_rejects_unknown_field(&cosmwasm_state, "CosmWasmAnchorState");

    let expected_juno = ExpectedJunoReceipt {
        source_chain: "arbitrum".to_string(),
        receipt_hash: "0x1111".to_string(),
        expected_parent_hash: Some("0x0000".to_string()),
        expected_sequence: Some(1),
        expected_mmr_root: Some("0x2222".to_string()),
    };
    assert_rejects_unknown_field(&expected_juno, "ExpectedJunoReceipt");

    let evm_cfg = EvmAnchorConfig {
        rpc_url: "http://127.0.0.1:8545".to_string(),
        contract_address: [0x11; 20],
        submitter_address: Some([0x22; 20]),
        chain_id: Some(31337),
        poll_interval_ms: 100,
        max_receipt_polls: 10,
    };
    assert_rejects_unknown_field(&evm_cfg, "EvmAnchorConfig");

    let onchain_record = OnChainCheckpointRecord {
        leaf_count: 5,
        mmr_size: 8,
        mmr_root: leaf(0x01),
        profile_digest: leaf(0x02),
        covered_up_to: leaf(0x03),
        action_gate_receipt_hash: leaf(0x04),
        anchored_at: 1_700_000_000,
        submitter: [0x33; 20],
    };
    assert_rejects_unknown_field(&onchain_record, "OnChainCheckpointRecord");

    let evm_submission = EvmAnchorSubmission {
        tx_hash: format!("0x{:064x}", 1u64),
        block_number: Some(42),
        newly_anchored: true,
    };
    assert_rejects_unknown_field(&evm_submission, "EvmAnchorSubmission");

    let social_proof = SocialProof {
        provider: SocialProvider::GitHub,
        account_id: "github:arkhe-dev".to_string(),
        bidirectional_digest: leaf(0x10),
    };
    assert_rejects_unknown_field(&social_proof, "SocialProof");

    let thurin_record = ThurinRecord {
        name: "thurin.security".to_string(),
        value_digest: leaf(0x20),
    };
    assert_rejects_unknown_field(&thurin_record, "ThurinRecord");

    let identity_node = IdentityNode {
        key_fingerprint: "0123456789abcdef0123456789abcdef01234567".to_string(),
        ethereum_address: "0x1111111111111111111111111111111111111111".to_string(),
        registry_index: 0,
        armored_key_digest: leaf(0x30),
        social_proofs: vec![social_proof],
        records: vec![thurin_record],
        verified_at: 1_700_000_000,
        proof_digest: leaf(0x40),
        verifier_public_key: [0x55; 32],
        verifier_signature: [0x66; 64],
    };
    assert_rejects_unknown_field(&identity_node, "IdentityNode");
}

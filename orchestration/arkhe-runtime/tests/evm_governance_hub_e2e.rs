//! Teste de integração ponta a ponta (E2E) do cliente único de governança EVM
//! (`EvmGovernanceHubClient`) e do relayer assíncrono Solana MMR (`SolanaMmrRelayer`)
//! executando contra uma instância real local do `anvil` com contratos compilados de
//! `contracts/agievm/src/`.

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arkhe_federation_proto::{
    sign_quarantine_order, MtlsMaterials, NetworkQuarantineOrder, OodHoldState, PROTOCOL_VERSION,
};
use arkhe_runtime::evm_governance_hub::{
    anchor_post_mmr_root_discriminator, EvmGovernanceHubClient, EvmHubAddresses, EvmHubError,
    FleetOodDemotionReporter, SolanaMmrRelayer, ARKHE_VERIFY_PROGRAM_ID,
};
use arkhe_runtime::federation::{FederationConfig, FederationCoordinator, RegionalHubEndpoint};
use axum::{extract::State, routing::post, Json, Router};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};

/// Conta 0 (admin/deployer) e Conta 1 (governança) padrão determinísticas do Anvil.
const ANVIL_ACCOUNT_0: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
const ANVIL_ACCOUNT_1: &str = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
const SEL_SET_GOVERNANCE: &str = "ab033ea9"; // setGovernance(address)
const SEL_REGISTER_POLICY: &str = "ab81cab9"; // registerPolicy(bytes32,bytes32,uint8,bytes32,uint64,bytes32)

struct AnvilGuard {
    child: Child,
}

impl Drop for AnvilGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_tcp_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind em porta efêmera");
    listener.local_addr().expect("endereço local").port()
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("raiz do repositório")
}

fn load_foundry_bytecode(contract_file: &str, contract_name: &str) -> String {
    let artifact_path = repo_root()
        .join("contracts/agievm/out")
        .join(contract_file)
        .join(format!("{contract_name}.json"));
    let raw = std::fs::read_to_string(&artifact_path).unwrap_or_else(|e| {
        panic!(
            "artefato Foundry ausente em {} (execute `forge build` em contracts/agievm): {e}",
            artifact_path.display()
        )
    });
    let parsed: Value = serde_json::from_str(&raw).expect("JSON válido do artefato Foundry");
    let obj = parsed["bytecode"]["object"]
        .as_str()
        .expect("bytecode.object presente");
    if obj.starts_with("0x") {
        obj.to_string()
    } else {
        format!("0x{obj}")
    }
}

fn encode_abi_address(addr: &str) -> String {
    let clean = addr.trim().strip_prefix("0x").unwrap_or(addr.trim());
    format!("{clean:0>64}")
}

fn encode_abi_u64(val: u64) -> String {
    format!("{val:064x}")
}

async fn deploy_contract(
    client: &EvmGovernanceHubClient,
    bytecode_hex: &str,
    constructor_args_hex: &str,
) -> String {
    let initcode = format!(
        "0x{}{}",
        bytecode_hex.strip_prefix("0x").unwrap_or(bytecode_hex),
        constructor_args_hex
    );
    let receipt = client
        .send_transaction_and_wait(ANVIL_ACCOUNT_0, None, &initcode)
        .await
        .expect("deploy no Anvil deve suceder");
    receipt["contractAddress"]
        .as_str()
        .expect("contractAddress no recibo")
        .to_string()
}

#[derive(Default)]
struct MockSolanaState {
    received_posts: Mutex<Vec<Value>>,
}

async fn handle_mock_solana_rpc(
    State(state): State<Arc<MockSolanaState>>,
    Json(body): Json<Value>,
) -> Json<Value> {
    let params = body["params"][0].clone();
    let idx = {
        let mut guard = state.received_posts.lock().unwrap();
        guard.push(params);
        guard.len()
    };
    Json(json!({
        "jsonrpc": "2.0",
        "id": body["id"],
        "result": format!("SolanaMockSig{idx:04}")
    }))
}

#[tokio::test]
async fn e2e_evm_governance_hub_client_and_async_solana_mmr_relayer_against_anvil() {
    // 1. Sobe nó Anvil local em porta efêmera.
    let anvil_port = free_tcp_port();
    let anvil_url = format!("http://127.0.0.1:{anvil_port}");
    let anvil_child = Command::new("anvil")
        .arg("--port")
        .arg(anvil_port.to_string())
        .arg("--disable-code-size-limit")
        .arg("--silent")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("binário `anvil` deve estar disponível no PATH");
    let _anvil = AnvilGuard { child: anvil_child };

    // Aguarda prontidão do nó Anvil.
    let bootstrap_client = EvmGovernanceHubClient::new(
        &anvil_url,
        EvmHubAddresses {
            action_gate: ANVIL_ACCOUNT_0.to_string(),
            safety_plane: String::new(),
            aegis_policy_registry: String::new(),
            model_registry: String::new(),
            wavs_sgx_tee_verifier: String::new(),
            receipt_anchor: String::new(),
        },
    )
    .expect("bootstrap_client HTTP endurecido deve inicializar");
    let mut ready = false;
    for _ in 0..40 {
        if bootstrap_client.chain_id().await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "Anvil não respondeu a tempo em {anvil_url}");
    assert_eq!(bootstrap_client.chain_id().await.unwrap(), 31337);

    // 2. Implanta contratos reais consolidados do hub EVM (`contracts/agievm/src/`).
    let aegis_addr = deploy_contract(
        &bootstrap_client,
        &load_foundry_bytecode("AegisPolicyRegistry.sol", "AegisPolicyRegistry"),
        "",
    )
    .await;

    // Separação de papéis obrigatória: admin (conta 0) define governance (conta 1).
    bootstrap_client
        .send_transaction_and_wait(
            ANVIL_ACCOUNT_0,
            Some(&aegis_addr),
            &format!(
                "0x{SEL_SET_GOVERNANCE}{}",
                encode_abi_address(ANVIL_ACCOUNT_1)
            ),
        )
        .await
        .expect("setGovernance deve suceder");

    let safety_addr = deploy_contract(
        &bootstrap_client,
        &load_foundry_bytecode("SafetyPlane.sol", "SafetyPlane"),
        &format!(
            "{}{}{}{}",
            encode_abi_address(ANVIL_ACCOUNT_0),
            encode_abi_address(&aegis_addr),
            encode_abi_u64(3600),
            encode_abi_u64(100)
        ),
    )
    .await;

    let model_registry_addr = deploy_contract(
        &bootstrap_client,
        &load_foundry_bytecode("ModelRegistry.sol", "ModelRegistry"),
        "",
    )
    .await;

    let receipt_anchor_addr = deploy_contract(
        &bootstrap_client,
        &load_foundry_bytecode("WormGraphReceiptAnchor.sol", "WormGraphReceiptAnchor"),
        &encode_abi_address(ANVIL_ACCOUNT_0),
    )
    .await;

    let hub_client = EvmGovernanceHubClient::new(
        &anvil_url,
        EvmHubAddresses {
            action_gate: ANVIL_ACCOUNT_0.to_string(),
            safety_plane: safety_addr,
            aegis_policy_registry: aegis_addr,
            model_registry: model_registry_addr,
            wavs_sgx_tee_verifier: ANVIL_ACCOUNT_0.to_string(),
            receipt_anchor: receipt_anchor_addr,
        },
    )
    .expect("hub_client HTTP endurecido deve inicializar");

    // 3. Verifica ciclo de vida de skill no AegisPolicyRegistry consolidado (pin -> ativo -> revoke -> bloqueado).
    let skill_id = [0x11u8; 32];
    let skill_hash = [0x22u8; 32];

    let before_pin = hub_client.verify_skill(skill_id, skill_hash).await.unwrap();
    assert!(!before_pin.valid, "skill não fixado deve falhar fechado");

    hub_client
        .pin_skill(ANVIL_ACCOUNT_1, skill_id, skill_hash)
        .await
        .unwrap();
    let after_pin = hub_client.verify_skill(skill_id, skill_hash).await.unwrap();
    assert!(
        after_pin.valid,
        "skill fixado pela governança deve ser válido"
    );

    hub_client
        .revoke_skill(ANVIL_ACCOUNT_1, skill_id)
        .await
        .unwrap();
    let after_revoke = hub_client.verify_skill(skill_id, skill_hash).await.unwrap();
    assert!(!after_revoke.valid, "skill revogado deve bloquear execução");

    // 4. Verifica estado unificado do SafetyPlane (disjuntor inativo, heartbeat fresco quando não forçado).
    assert!(!hub_client.is_circuit_breaker_tripped().await.unwrap());
    assert!(hub_client.is_heartbeat_fresh().await.unwrap());

    // 5. Sobe servidor mock Solana RPC para validar `post_mmr_root` assíncrono.
    let solana_state = Arc::new(MockSolanaState::default());
    let app = Router::new()
        .route("/", post(handle_mock_solana_rpc))
        .with_state(Arc::clone(&solana_state));
    let solana_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let solana_addr = solana_listener.local_addr().unwrap();
    let solana_url = format!("http://{solana_addr}");
    let solana_server = tokio::spawn(async move {
        let _ = axum::serve(solana_listener, app).await;
    });

    let mut relayer = SolanaMmrRelayer::new(&solana_url, "ArkheRelayerAuthority1111111111111111")
        .expect("SolanaMmrRelayer HTTP endurecido deve inicializar");

    // Sem recibos ancorados, sync_once não submete nada.
    assert!(relayer.sync_once(&hub_client).await.unwrap().is_none());

    // 6. Ancora recibo #1 no WormGraphReceiptAnchor e sincroniza assincronamente para Solana.
    hub_client
        .anchor_receipt(ANVIL_ACCOUNT_0, [0xA1u8; 32], [0xB1u8; 32], [0xC1u8; 32])
        .await
        .unwrap();
    let relay1 = relayer
        .sync_once(&hub_client)
        .await
        .unwrap()
        .expect("checkpoint #1 deve ser ancorado na Solana");
    assert_eq!(relay1.leaf_count, 1);
    assert_ne!(relay1.root, [0u8; 32]);
    assert_eq!(relayer.last_relayed_leaf_count(), 1);

    // Chamada repetida sem novo recibo é idempotente (nenhuma transação duplicada).
    assert!(relayer.sync_once(&hub_client).await.unwrap().is_none());

    // 7. Ancora recibo #2 e valida progressão monotônica do MMR root e payload Anchor `post_mmr_root`.
    hub_client
        .anchor_receipt(ANVIL_ACCOUNT_0, [0xA2u8; 32], [0xB1u8; 32], [0xC2u8; 32])
        .await
        .unwrap();
    let relay2 = relayer
        .sync_once(&hub_client)
        .await
        .unwrap()
        .expect("checkpoint #2 deve ser ancorado na Solana");
    assert_eq!(relay2.leaf_count, 2);
    assert_ne!(relay2.root, relay1.root);

    let posts = solana_state.received_posts.lock().unwrap();
    assert_eq!(posts.len(), 2);
    assert_eq!(posts[1]["programId"], ARKHE_VERIFY_PROGRAM_ID);
    assert_eq!(posts[1]["pdaSeed"], "mmr_root");
    assert_eq!(posts[1]["leafCount"], 2);

    // Valida discriminador Anchor de 8 bytes no instructionData enviado.
    let instr_hex = posts[1]["instructionData"].as_str().unwrap();
    let instr_bytes = hex::decode(instr_hex.strip_prefix("0x").unwrap()).unwrap();
    assert_eq!(instr_bytes.len(), 48);
    assert_eq!(&instr_bytes[..8], &anchor_post_mmr_root_discriminator());
    assert_eq!(&instr_bytes[8..40], &relay2.root);
    assert_eq!(&instr_bytes[40..48], &2u64.to_le_bytes());

    solana_server.abort();
}

fn build_test_federation_config(
    instance_id: &str,
    runtime_seed: u8,
    quarantine_signer: &SigningKey,
) -> FederationConfig {
    let cog_key = SigningKey::from_bytes(&[runtime_seed.wrapping_add(1); 32]);
    let ver_key = SigningKey::from_bytes(&[runtime_seed.wrapping_add(2); 32]);
    let gateway_key = SigningKey::from_bytes(&[runtime_seed.wrapping_add(3); 32]);
    let runtime_key = SigningKey::from_bytes(&[runtime_seed; 32]);

    FederationConfig {
        instance_id: instance_id.to_string(),
        region_id: "sa-east-1".to_string(),
        regional_hubs: vec![RegionalHubEndpoint {
            hub_id: format!("hub-{instance_id}"),
            region_id: "sa-east-1".to_string(),
            cognition_url: "https://127.0.0.1:1".to_string(),
            cognition_server_domain: "cognition.arkhe.local".to_string(),
            cognition_verifying_key: cog_key.verifying_key(),
            verifier_url: "https://127.0.0.1:2".to_string(),
            verifier_server_domain: "verifier.arkhe.local".to_string(),
            verifier_verifying_key: ver_key.verifying_key(),
            evidence_anchor: None,
            quarantine_url: None,
            quarantine_server_domain: None,
            hub_verifying_key: ver_key.verifying_key(),
        }],
        quorum_k: 1,
        quorum_n: 1,
        trusted_quarantine_signers: vec![quarantine_signer.verifying_key()],
        gateway_verifying_key: gateway_key.verifying_key(),
        runtime_signing_key: runtime_key,
        mtls: MtlsMaterials {
            ca_cert_pem: b"test-ca".to_vec(),
            cert_pem: b"test-cert".to_vec(),
            key_pem: b"test-key".to_vec(),
        },
        tenant_id: "tenant-ood-e2e".to_string(),
        rpc_timeout: Duration::from_secs(3),
        quarantine_listen_addr: None,
        quarantine_allowed_peers: Vec::new(),
        correlated_audit_path: None,
        emergent_policy_budget: Default::default(),
        seam_s7: None,
        fleet_ood_reporter: None,
        cascade_revocation_sla_ms: arkhe_runtime::federation::DEFAULT_CASCADE_REVOCATION_SLA_MS,
        local_workload_identity: None,
        trusted_workloads: Vec::new(),
        durability_profile: None,
    }
}

#[tokio::test]
async fn test_fleet_ood_shift_triggers_graduated_demotion_on_aegis_policy_registry() {
    // 1. Sobe nó Anvil local em porta efêmera.
    let anvil_port = free_tcp_port();
    let anvil_url = format!("http://127.0.0.1:{anvil_port}");
    let anvil_child = Command::new("anvil")
        .arg("--port")
        .arg(anvil_port.to_string())
        .arg("--silent")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("binário `anvil` deve estar disponível no PATH");
    let _anvil = AnvilGuard { child: anvil_child };

    let bootstrap_client = EvmGovernanceHubClient::new(
        &anvil_url,
        EvmHubAddresses {
            action_gate: ANVIL_ACCOUNT_0.to_string(),
            safety_plane: String::new(),
            aegis_policy_registry: String::new(),
            model_registry: String::new(),
            wavs_sgx_tee_verifier: String::new(),
            receipt_anchor: String::new(),
        },
    )
    .expect("bootstrap_client HTTP endurecido deve inicializar");
    let mut ready = false;
    for _ in 0..40 {
        if bootstrap_client.chain_id().await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "Anvil não respondeu a tempo em {anvil_url}");

    // 2. Implanta AegisPolicyRegistry real e registra uma política ativa (latestVersion == 1).
    let aegis_addr = deploy_contract(
        &bootstrap_client,
        &load_foundry_bytecode("AegisPolicyRegistry.sol", "AegisPolicyRegistry"),
        "",
    )
    .await;

    let policy_id = [0x42u8; 32];
    let model_id = [0x10u8; 32];
    let action_scope = [0x20u8; 32];
    let metadata_hash = [0x30u8; 32];
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("relógio do sistema")
        .as_secs() as i64;
    let expires_at = (now_unix as u64).saturating_add(86_400);

    let register_calldata = format!(
        "0x{SEL_REGISTER_POLICY}{}{}{:064x}{}{:064x}{}",
        hex::encode(policy_id),
        hex::encode(model_id),
        1u8, // RiskLevel.MEDIUM
        hex::encode(action_scope),
        expires_at,
        hex::encode(metadata_hash),
    );
    bootstrap_client
        .send_transaction_and_wait(ANVIL_ACCOUNT_0, Some(&aegis_addr), &register_calldata)
        .await
        .expect("registerPolicy deve suceder com emissor autorizado");

    let hub_client = Arc::new(
        EvmGovernanceHubClient::new(
            &anvil_url,
            EvmHubAddresses {
                action_gate: ANVIL_ACCOUNT_0.to_string(),
                safety_plane: String::new(),
                aegis_policy_registry: aegis_addr,
                model_registry: String::new(),
                wavs_sgx_tee_verifier: ANVIL_ACCOUNT_0.to_string(),
                receipt_anchor: String::new(),
            },
        )
        .expect("hub_client HTTP endurecido deve inicializar")
        .with_ood_reporter_sender(ANVIL_ACCOUNT_0),
    );

    // 3. Valida estágio inicial (0 = NOMINAL) e rejeição fail-closed de entradas nulas.
    assert_eq!(hub_client.get_policy_stage(policy_id).await.unwrap(), 0);
    assert!(matches!(
        hub_client.get_policy_stage([0u8; 32]).await,
        Err(EvmHubError::InvalidInput(_))
    ));
    assert!(matches!(
        hub_client
            .report_fleet_ood_shift(ANVIL_ACCOUNT_0, [0u8; 32], [0xAAu8; 32], [0xBBu8; 32], 1)
            .await,
        Err(EvmHubError::InvalidInput(_))
    ));
    assert!(matches!(
        hub_client
            .report_fleet_ood_shift(ANVIL_ACCOUNT_0, policy_id, [0u8; 32], [0xBBu8; 32], 1)
            .await,
        Err(EvmHubError::InvalidInput(_))
    ));
    assert!(matches!(
        hub_client
            .report_fleet_ood_shift(ANVIL_ACCOUNT_0, policy_id, [0xAAu8; 32], [0u8; 32], 1)
            .await,
        Err(EvmHubError::InvalidInput(_))
    ));

    // 4. Conecta 2 coordenadores L10 distintos ao mesmo AegisPolicyRegistry via FleetOodDemotionReporter.
    let quarantine_signer = SigningKey::from_bytes(&[0x99u8; 32]);
    let reporter: Arc<dyn FleetOodDemotionReporter> = hub_client.clone();

    let coord_alpha = FederationCoordinator::try_new(build_test_federation_config(
        "fleet-node-alpha",
        0x11,
        &quarantine_signer,
    ))
    .expect("coord_alpha válido")
    .with_fleet_ood_reporter(Arc::clone(&reporter))
    .with_fleet_ood_policy_id(policy_id);

    let coord_beta = FederationCoordinator::try_new(build_test_federation_config(
        "fleet-node-beta",
        0x22,
        &quarantine_signer,
    ))
    .expect("coord_beta válido")
    .with_fleet_ood_reporter(Arc::clone(&reporter))
    .with_fleet_ood_policy_id(policy_id);

    let mut order_1 = NetworkQuarantineOrder {
        protocol_version: PROTOCOL_VERSION.into(),
        order_id: "ood-shift-order-1".into(),
        issuer_hub_id: "hub-monitor".into(),
        region_id: "sa-east-1".into(),
        reason: "ood_shift_detected:wasserstein_exceeded".into(),
        coherence_score_e6: 250_000,
        threshold_e6: 750_000,
        issued_at_unix: now_unix,
        expires_at_unix: now_unix.saturating_add(600),
        attestations: Vec::new(),
        canonical_digest: Vec::new(),
        signer_public_key: Vec::new(),
        signature: Vec::new(),
        ood_hold_state: OodHoldState::OodHold as i32,
    };
    sign_quarantine_order(&mut order_1, &quarantine_signer);

    // 5. Instância 1 reporta shift OOD: abaixo do quórum padrão (2), estágio permanece em 0.
    let ack_alpha_1 = coord_alpha
        .apply_network_quarantine_order(order_1.clone(), now_unix)
        .await
        .expect("coord_alpha deve processar ordem OOD");
    assert!(ack_alpha_1.quarantine_active);
    assert_eq!(
        hub_client.get_policy_stage(policy_id).await.unwrap(),
        0,
        "1 instância distinta não deve acionar rebaixamento (quórum=2)"
    );

    // 6. Reporte duplicado da mesma instância na mesma época é idempotente e não infla o quórum.
    let mut order_1_dup = order_1.clone();
    order_1_dup.order_id = "ood-shift-order-1-dup".into();
    order_1_dup.canonical_digest.clear();
    order_1_dup.signer_public_key.clear();
    order_1_dup.signature.clear();
    sign_quarantine_order(&mut order_1_dup, &quarantine_signer);

    let ack_alpha_dup = coord_alpha
        .apply_network_quarantine_order(order_1_dup, now_unix)
        .await
        .expect("reporte duplicado da mesma instância deve suceder de forma idempotente");
    assert!(ack_alpha_dup.quarantine_active);
    assert_eq!(
        hub_client.get_policy_stage(policy_id).await.unwrap(),
        0,
        "reporte duplicado da mesma instância na mesma época não pode inflar quórum"
    );

    // 7. Instância 2 distinta reporta shift OOD na mesma época: quórum atingido, estágio avança 0 -> 1.
    let ack_beta = coord_beta
        .apply_network_quarantine_order(order_1, now_unix)
        .await
        .expect("coord_beta deve processar ordem OOD");
    assert!(ack_beta.quarantine_active);
    assert_eq!(
        hub_client.get_policy_stage(policy_id).await.unwrap(),
        1,
        "2 instâncias distintas na mesma época devem avançar getPolicyStage de 0 para 1"
    );
}

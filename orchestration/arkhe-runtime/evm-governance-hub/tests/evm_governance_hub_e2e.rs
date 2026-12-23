//! Teste de integração ponta a ponta (E2E) do cliente único de governança EVM
//! (`EvmGovernanceHubClient`) e do relayer assíncrono Solana MMR (`SolanaMmrRelayer`)
//! executando contra uma instância real local do `anvil` com contratos compilados de
//! `contracts/agievm/src/`.

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arkhe_evm_governance_hub::{
    anchor_post_mmr_root_discriminator, EvmGovernanceHubClient, EvmHubAddresses, EvmHubError,
    MmrCheckpoint, SolanaMmrRelayer, ARKHE_VERIFY_PROGRAM_ID, MAX_RPC_RESPONSE_BYTES,
};
use axum::{
    extract::State,
    http::{header, StatusCode},
    response::IntoResponse,
    routing::post,
    Json, Router,
};
use serde_json::{json, Value};

/// Conta 0 (admin/deployer) e Conta 1 (governança) padrão determinísticas do Anvil.
const ANVIL_ACCOUNT_0: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
const ANVIL_ACCOUNT_1: &str = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
const SEL_SET_GOVERNANCE: &str = "ab033ea9"; // setGovernance(address)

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
        .join("../../..")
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
    );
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
    );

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

    let mut relayer = SolanaMmrRelayer::new(&solana_url, "ArkheRelayerAuthority1111111111111111");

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

fn dummy_addresses() -> EvmHubAddresses {
    EvmHubAddresses {
        action_gate: ANVIL_ACCOUNT_0.to_string(),
        safety_plane: ANVIL_ACCOUNT_0.to_string(),
        aegis_policy_registry: ANVIL_ACCOUNT_0.to_string(),
        model_registry: ANVIL_ACCOUNT_0.to_string(),
        wavs_sgx_tee_verifier: ANVIL_ACCOUNT_0.to_string(),
        receipt_anchor: ANVIL_ACCOUNT_0.to_string(),
    }
}

#[tokio::test]
async fn rejects_http_3xx_redirect_and_invalid_urls() {
    // URLs inválidas, com credenciais embutidas ou link-local/metadata devem falhar fechado.
    for bad_url in [
        "http://user:pass@127.0.0.1:8545",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "file:///etc/passwd",
    ] {
        assert!(
            matches!(
                EvmGovernanceHubClient::try_new(bad_url, dummy_addresses()),
                Err(EvmHubError::InvalidUrl(_))
            ),
            "EvmGovernanceHubClient::try_new deve rejeitar {bad_url}"
        );
        assert!(
            matches!(
                SolanaMmrRelayer::try_new(bad_url, "ArkheRelayerAuthority1111111111111111"),
                Err(EvmHubError::InvalidUrl(_))
            ),
            "SolanaMmrRelayer::try_new deve rejeitar {bad_url}"
        );
    }

    // Servidor local que tenta redirecionar (302) para o endpoint de metadata link-local.
    let redirect_app = Router::new().route(
        "/",
        post(|| async {
            (
                StatusCode::FOUND,
                [(header::LOCATION, "http://169.254.169.254/latest/meta-data/")],
                "",
            )
                .into_response()
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let redirect_url = format!("http://{addr}");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, redirect_app).await;
    });

    let client = EvmGovernanceHubClient::try_new(&redirect_url, dummy_addresses()).unwrap();
    let evm_err = client
        .chain_id()
        .await
        .expect_err("cliente EVM deve bloquear redirecionamento HTTP 3xx");
    assert!(
        matches!(evm_err, EvmHubError::InvalidResponse(ref msg) if msg.contains("302")),
        "erro inesperado ao bloquear redirect EVM: {evm_err:?}"
    );

    let mut relayer =
        SolanaMmrRelayer::try_new(&redirect_url, "ArkheRelayerAuthority1111111111111111").unwrap();
    let checkpoint = MmrCheckpoint {
        root: [0xABu8; 32],
        leaf_count: 1,
        evm_chain_id: 31337,
        evm_block_number: 1,
    };
    let solana_err = relayer
        .relay_checkpoint(&checkpoint)
        .await
        .expect_err("relayer Solana deve bloquear redirecionamento HTTP 3xx");
    assert!(
        matches!(solana_err, EvmHubError::InvalidResponse(ref msg) if msg.contains("302")),
        "erro inesperado ao bloquear redirect Solana: {solana_err:?}"
    );

    server.abort();
}

#[tokio::test]
async fn rejects_rpc_response_exceeding_4_mib() {
    let oversized_app = Router::new().route(
        "/",
        post(|| async {
            let body = "a".repeat(MAX_RPC_RESPONSE_BYTES + 1024);
            (StatusCode::OK, body)
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, oversized_app).await;
    });

    let client = EvmGovernanceHubClient::try_new(&url, dummy_addresses()).unwrap();
    let err = client
        .chain_id()
        .await
        .expect_err("resposta JSON-RPC acima de 4 MiB deve ser rejeitada");
    assert!(
        matches!(
            err,
            EvmHubError::ResponseTooLarge {
                max_bytes: MAX_RPC_RESPONSE_BYTES
            }
        ),
        "erro inesperado para resposta >4 MiB: {err:?}"
    );

    server.abort();
}

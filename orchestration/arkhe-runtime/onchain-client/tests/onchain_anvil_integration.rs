//! Teste de integração ponta a ponta do cliente on-chain de `arkhe-runtime`
//! contra uma instância local do Anvil, exercitando os cinco contratos canônicos
//! AGIEVM (`ActionGate`, `SafetyPlane`, `AegisPolicyRegistry`, `WavsSgxTeeVerifier`,
//! `ProofSchemeRouter`) e a ancoragem de raízes de recibos MMR para `arkhe-verify` (Solana).

use arkhe_onchain_client::{
    encode_address, encode_u64, AgievmContractAddresses, AgievmOnchainClient, EvmAddress,
    MmrAnchorError, OnchainClientError, ProofSchemeStatus, SolanaMmrAnchorClient,
    ARKHE_VERIFY_PROGRAM_ID, MAX_RPC_RESPONSE_BYTES, MMR_ROOT_SEED,
};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct AnvilGuard {
    child: Child,
}

impl Drop for AnvilGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn find_foundry_bin(name: &str) -> PathBuf {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let candidate = PathBuf::from(home).join(".foundry/bin").join(name);
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!("binário Foundry `{name}` não encontrado no PATH nem em ~/.foundry/bin");
}

fn repo_root() -> PathBuf {
    // CARGO_MANIFEST_DIR aponta para <repo>/orchestration/arkhe-runtime/onchain-client
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .expect("raiz do repositório")
        .to_path_buf()
}

fn load_creation_bytecode(agievm_dir: &Path, artifact_rel: &str) -> Vec<u8> {
    let artifact_path = agievm_dir.join("out").join(artifact_rel);
    let raw = std::fs::read_to_string(&artifact_path)
        .unwrap_or_else(|e| panic!("falha ao ler artefato {}: {e}", artifact_path.display()));
    let json: serde_json::Value = serde_json::from_str(&raw).expect("JSON de artefato válido");
    let obj = json
        .pointer("/bytecode/object")
        .and_then(|v| v.as_str())
        .expect("bytecode.object ausente no artefato");
    let stripped = obj.strip_prefix("0x").unwrap_or(obj);
    hex::decode(stripped).expect("hex válido de bytecode")
}

fn ensure_agievm_built(agievm_dir: &Path) {
    let marker = agievm_dir.join("out/ActionGate.sol/ActionGate.json");
    if marker.is_file() {
        return;
    }
    let forge = find_foundry_bin("forge");
    let status = Command::new(forge)
        .arg("build")
        .current_dir(agievm_dir)
        .status()
        .expect("falha ao executar forge build");
    assert!(status.success(), "forge build falhou");
}

fn pick_free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind em porta efêmera");
    listener.local_addr().expect("local_addr").port()
}

#[tokio::test]
async fn agievm_onchain_contracts_and_solana_mmr_anchor_e2e_against_anvil() {
    let agievm_dir = repo_root().join("contracts/agievm");
    ensure_agievm_built(&agievm_dir);

    let port = pick_free_port();
    let rpc_url = format!("http://127.0.0.1:{port}");
    let anvil = find_foundry_bin("anvil");

    let child = Command::new(anvil)
        .args([
            "--port",
            &port.to_string(),
            "--host",
            "127.0.0.1",
            "--silent",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("falha ao iniciar anvil");
    let _guard = AnvilGuard { child };

    let zero_addr = EvmAddress([0u8; 20]);
    let bootstrap_client = AgievmOnchainClient::new(
        &rpc_url,
        AgievmContractAddresses {
            action_gate: zero_addr,
            safety_plane: zero_addr,
            aegis_policy_registry: zero_addr,
            wavs_sgx_tee_verifier: zero_addr,
            proof_scheme_router: zero_addr,
        },
    )
    .expect("bootstrap client");

    // Aguarda Anvil aceitar conexões JSON-RPC.
    let mut ready = false;
    for _ in 0..40 {
        if bootstrap_client.eth_chain_id().await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "Anvil não respondeu em {rpc_url}");

    let accounts = bootstrap_client.eth_accounts().await.expect("eth_accounts");
    let deployer = accounts[0];
    let governance = accounts[1];

    // 1. Deploy dos contratos canônicos AGIEVM no Anvil.
    let aegis_bc = load_creation_bytecode(
        &agievm_dir,
        "AegisPolicyRegistry.sol/AegisPolicyRegistry.json",
    );
    let aegis_addr = bootstrap_client
        .deploy_contract(deployer, &aegis_bc)
        .await
        .expect("deploy AegisPolicyRegistry");

    let mut safety_init = load_creation_bytecode(&agievm_dir, "SafetyPlane.sol/SafetyPlane.json");
    safety_init.extend_from_slice(&encode_address(aegis_addr));
    let safety_addr = bootstrap_client
        .deploy_contract(deployer, &safety_init)
        .await
        .expect("deploy SafetyPlane");

    let ecdsa_bc = load_creation_bytecode(&agievm_dir, "ECDSAVerifier.sol/ECDSAVerifier.json");
    let ecdsa_addr = bootstrap_client
        .deploy_contract(deployer, &ecdsa_bc)
        .await
        .expect("deploy ECDSAVerifier");

    let model_reg_bc = load_creation_bytecode(&agievm_dir, "ModelRegistry.sol/ModelRegistry.json");
    let model_reg_addr = bootstrap_client
        .deploy_contract(deployer, &model_reg_bc)
        .await
        .expect("deploy ModelRegistry");

    let mut tee_init = load_creation_bytecode(
        &agievm_dir,
        "WavsSgxTeeVerifier.sol/WavsSgxTeeVerifier.json",
    );
    tee_init.extend_from_slice(&encode_address(deployer));
    tee_init.extend_from_slice(&encode_u64(3600));
    let tee_addr = bootstrap_client
        .deploy_contract(deployer, &tee_init)
        .await
        .expect("deploy WavsSgxTeeVerifier");

    let mut router_init =
        load_creation_bytecode(&agievm_dir, "ProofSchemeRouter.sol/ProofSchemeRouter.json");
    router_init.extend_from_slice(&encode_address(deployer));
    let router_addr = bootstrap_client
        .deploy_contract(deployer, &router_init)
        .await
        .expect("deploy ProofSchemeRouter");

    let gate_version = [0x01u8; 32];
    let policy_id = [0x02u8; 32];
    let mut gate_init = load_creation_bytecode(&agievm_dir, "ActionGate.sol/ActionGate.json");
    gate_init.extend_from_slice(&encode_address(safety_addr));
    gate_init.extend_from_slice(&encode_address(ecdsa_addr));
    gate_init.extend_from_slice(&encode_address(model_reg_addr));
    gate_init.extend_from_slice(&gate_version);
    gate_init.extend_from_slice(&policy_id);
    let gate_addr = bootstrap_client
        .deploy_contract(deployer, &gate_init)
        .await
        .expect("deploy ActionGate");

    let client = AgievmOnchainClient::new(
        &rpc_url,
        AgievmContractAddresses {
            action_gate: gate_addr,
            safety_plane: safety_addr,
            aegis_policy_registry: aegis_addr,
            wavs_sgx_tee_verifier: tee_addr,
            proof_scheme_router: router_addr,
        },
    )
    .expect("client");

    let mut receipt_hashes: Vec<[u8; 32]> = Vec::new();

    // 2. AegisPolicyRegistry: separação de poderes (admin != governance) -> pin -> ativo -> revoke -> fail-closed.
    let r_gov = client
        .set_policy_governance(deployer, governance)
        .await
        .expect("set_policy_governance");
    receipt_hashes.push(r_gov.transaction_hash);

    let skill_id = [0xAAu8; 32];
    let skill_hash = [0xBBu8; 32];
    let r_pin = client
        .pin_skill(governance, skill_id, skill_hash)
        .await
        .expect("pin_skill");
    receipt_hashes.push(r_pin.transaction_hash);

    let (ok_pinned, _) = client
        .evaluate_skill(skill_id, skill_hash)
        .await
        .expect("evaluate_skill");
    assert!(ok_pinned, "skill fixado deveria ser aprovado");

    let r_rev = client
        .revoke_skill(governance, skill_id)
        .await
        .expect("revoke_skill");
    receipt_hashes.push(r_rev.transaction_hash);

    let (ok_revoked, _) = client
        .evaluate_skill(skill_id, skill_hash)
        .await
        .expect("evaluate_skill após revogação");
    assert!(!ok_revoked, "skill revogado deve falhar fechado");

    // 3. SafetyPlane: produção (IS_STAGE0_STUB == false) + heartbeat TTL canônico.
    assert!(
        !client
            .safety_plane_is_stage0_stub()
            .await
            .expect("IS_STAGE0_STUB"),
        "SafetyPlane de produção deve reportar IS_STAGE0_STUB == false"
    );
    let r_relayer = client
        .set_heartbeat_relayer(deployer, deployer)
        .await
        .expect("set_heartbeat_relayer");
    receipt_hashes.push(r_relayer.transaction_hash);

    let r_hb_cfg = client
        .set_heartbeat_config(deployer, true, 600)
        .await
        .expect("set_heartbeat_config");
    receipt_hashes.push(r_hb_cfg.transaction_hash);

    let fresh_before = client
        .is_heartbeat_fresh()
        .await
        .expect("is_heartbeat_fresh antes");
    assert!(
        !fresh_before,
        "sem heartbeat registrado deve falhar fechado"
    );

    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("relógio do sistema")
        .as_secs();
    let r_hb = client
        .record_heartbeat(deployer, 100, now_ts, [0xCCu8; 32])
        .await
        .expect("record_heartbeat");
    receipt_hashes.push(r_hb.transaction_hash);

    let fresh_after = client
        .is_heartbeat_fresh()
        .await
        .expect("is_heartbeat_fresh depois");
    assert!(fresh_after, "heartbeat recente deve ser considerado fresco");

    // 4. WavsSgxTeeVerifier: idade máxima e fixação de medição.
    assert_eq!(
        client
            .tee_max_attestation_age_secs()
            .await
            .expect("maxAttestationAgeSecs"),
        3600
    );
    let measurement = [0xDDu8; 32];
    assert!(!client
        .is_tee_measurement_pinned(measurement)
        .await
        .expect("medição antes"));
    let r_tee = client
        .set_pinned_tee_measurement(deployer, measurement, true)
        .await
        .expect("set_pinned_tee_measurement");
    receipt_hashes.push(r_tee.transaction_hash);
    assert!(client
        .is_tee_measurement_pinned(measurement)
        .await
        .expect("medição depois"));

    // 5. ProofSchemeRouter: ciclo de vida PQ STARK (Active -> Revoked).
    // keccak256("PROOF_SCHEME_PQ_STARK_HASH") dos vetores dourados cross-VM.
    let pq_scheme_id_bytes =
        hex::decode("e4e59e1268b891167580fb429d0a0c215583a2c440a21417d401765f17c17033").unwrap();
    let mut pq_scheme_id = [0u8; 32];
    pq_scheme_id.copy_from_slice(&pq_scheme_id_bytes);

    let r_pol_active = client
        .set_scheme_policy(deployer, pq_scheme_id, ProofSchemeStatus::Active, 0, false)
        .await
        .expect("set_scheme_policy Active");
    receipt_hashes.push(r_pol_active.transaction_hash);

    let (scheme_active, _) = client
        .evaluate_scheme_policy(pq_scheme_id)
        .await
        .expect("evaluate_scheme_policy Active");
    assert!(scheme_active, "esquema Active deve ser aceito");

    let r_pol_revoked = client
        .set_scheme_policy(deployer, pq_scheme_id, ProofSchemeStatus::Revoked, 0, false)
        .await
        .expect("set_scheme_policy Revoked");
    receipt_hashes.push(r_pol_revoked.transaction_hash);

    let (scheme_revoked, _) = client
        .evaluate_scheme_policy(pq_scheme_id)
        .await
        .expect("evaluate_scheme_policy Revoked");
    assert!(!scheme_revoked, "esquema Revoked deve falhar fechado");

    // 6. ActionGate: vínculo canônico dos contratos e consulta de nonce.
    let r_bind_reg = client
        .set_action_gate_policy_registry(deployer, aegis_addr)
        .await
        .expect("set_action_gate_policy_registry");
    receipt_hashes.push(r_bind_reg.transaction_hash);

    let r_bind_router = client
        .set_action_gate_proof_scheme_router(deployer, router_addr)
        .await
        .expect("set_action_gate_proof_scheme_router");
    receipt_hashes.push(r_bind_router.transaction_hash);

    let r_bind_tee = client
        .set_action_gate_tee_verifier(deployer, tee_addr)
        .await
        .expect("set_action_gate_tee_verifier");
    receipt_hashes.push(r_bind_tee.transaction_hash);

    assert_eq!(
        client
            .action_gate_safety_plane()
            .await
            .expect("action_gate_safety_plane"),
        safety_addr
    );
    assert_eq!(
        client
            .action_gate_policy_registry()
            .await
            .expect("action_gate_policy_registry"),
        aegis_addr
    );
    assert_eq!(
        client
            .action_gate_proof_scheme_router()
            .await
            .expect("action_gate_proof_scheme_router"),
        router_addr
    );
    assert_eq!(
        client
            .action_gate_tee_verifier()
            .await
            .expect("action_gate_tee_verifier"),
        tee_addr
    );
    assert_eq!(
        client
            .action_gate_last_nonce([0xEEu8; 32])
            .await
            .expect("lastNonce"),
        0
    );

    // 7. Ancoragem das raízes de recibos EVM no cliente MMR Solana (`arkhe-verify`).
    let mmr_root = SolanaMmrAnchorClient::compute_receipt_mmr_root(&receipt_hashes)
        .expect("raiz MMR dos recibos EVM");
    let leaf_count = receipt_hashes.len() as u64;
    let authority = [0x77u8; 32];
    let solana_client = SolanaMmrAnchorClient::default();

    let ix = solana_client
        .build_update_mmr_root_instruction(authority, 0, authority, mmr_root, leaf_count)
        .expect("instrução de ancoragem MMR válida");
    assert_eq!(ix.program_id, ARKHE_VERIFY_PROGRAM_ID);
    assert_eq!(ix.mmr_root_seed, MMR_ROOT_SEED);
    assert_eq!(ix.root, mmr_root);
    assert_eq!(ix.leaf_count, leaf_count);
    assert_eq!(ix.data.len(), 48);

    // Verifica fail-closed em tentativa de regressão da contagem de folhas.
    let regressed = solana_client.build_update_mmr_root_instruction(
        authority,
        leaf_count,
        authority,
        mmr_root,
        leaf_count - 1,
    );
    assert_eq!(
        regressed,
        Err(MmrAnchorError::NonMonotonicLeafCount {
            existing: leaf_count,
            proposed: leaf_count - 1
        })
    );
}

#[tokio::test]
async fn onchain_clients_reject_metadata_url_redirects_and_oversized_body() {
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener as TokioTcpListener;

    let zero_addr = EvmAddress([0u8; 20]);
    let addrs = AgievmContractAddresses {
        action_gate: zero_addr,
        safety_plane: zero_addr,
        aegis_policy_registry: zero_addr,
        wavs_sgx_tee_verifier: zero_addr,
        proof_scheme_router: zero_addr,
    };

    // 1. Rejeita URLs inseguras (plain HTTP externo, userinfo, link-local/metadata) em ambos clientes.
    for bad_url in [
        "http://rpc.example.com",
        "https://user:pass@rpc.example.com",
        "http://169.254.169.254/latest/meta-data",
        "https://169.254.169.254",
        "http://[fe80::1]:8545",
        "http://[::ffff:169.254.169.254]:8545",
    ] {
        assert!(
            matches!(
                AgievmOnchainClient::new(bad_url, addrs),
                Err(OnchainClientError::InvalidEndpointUrl(_))
            ),
            "AgievmOnchainClient deve rejeitar URL insegura: {bad_url}"
        );
        assert!(
            matches!(
                SolanaMmrAnchorClient::new(ARKHE_VERIFY_PROGRAM_ID, Some(bad_url.into())),
                Err(OnchainClientError::InvalidEndpointUrl(_))
            ),
            "SolanaMmrAnchorClient deve rejeitar URL insegura: {bad_url}"
        );
    }

    // 2. Rejeita redirect HTTP 302 em AgievmOnchainClient e SolanaMmrAnchorClient sem seguir.
    let evil_listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let evil_addr = evil_listener.local_addr().unwrap();
    let evil_hit = Arc::new(AtomicBool::new(false));
    let evil_hit_flag = Arc::clone(&evil_hit);
    let evil_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = evil_listener.accept().await {
            evil_hit_flag.store(true, Ordering::SeqCst);
            let _ = sock
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 31\r\nConnection: close\r\n\r\n{\"jsonrpc\":\"2.0\",\"result\":\"0x1\"}",
                )
                .await;
        }
    });

    let redirect_listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let redirect_addr = redirect_listener.local_addr().unwrap();
    let redirect_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut sock, _) = redirect_listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{evil_addr}/hijack\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
    });

    let evm_client = AgievmOnchainClient::new(format!("http://{redirect_addr}"), addrs).unwrap();
    let evm_redirect_err = evm_client
        .eth_chain_id()
        .await
        .expect_err("AgievmOnchainClient deve rejeitar 302");
    assert!(
        matches!(evm_redirect_err, OnchainClientError::RedirectRejected(302)),
        "esperado RedirectRejected(302) em EVM, obtido: {evm_redirect_err:?}"
    );

    let sol_client = SolanaMmrAnchorClient::new(
        ARKHE_VERIFY_PROGRAM_ID,
        Some(format!("http://{redirect_addr}")),
    )
    .unwrap();
    let sol_redirect_err = sol_client
        .send_signed_transaction("AAAA")
        .await
        .expect_err("SolanaMmrAnchorClient deve rejeitar 302");
    assert!(
        matches!(sol_redirect_err, OnchainClientError::RedirectRejected(302)),
        "esperado RedirectRejected(302) em Solana, obtido: {sol_redirect_err:?}"
    );
    redirect_task.await.unwrap();
    evil_task.abort();
    assert!(
        !evil_hit.load(Ordering::SeqCst),
        "Policy::none() não pode seguir redirect"
    );

    // 3. Rejeita resposta acima de MAX_RPC_RESPONSE_BYTES em ambos clientes.
    let big_listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let big_addr = big_listener.local_addr().unwrap();
    let big_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut sock, _) = big_listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let oversized_len = MAX_RPC_RESPONSE_BYTES + 64;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {oversized_len}\r\nConnection: close\r\n\r\n"
            );
            let _ = sock.write_all(head.as_bytes()).await;
            let chunk = vec![b' '; 64 * 1024];
            let mut remaining = oversized_len;
            while remaining > 0 {
                let to_write = remaining.min(chunk.len());
                if sock.write_all(&chunk[..to_write]).await.is_err() {
                    break;
                }
                remaining -= to_write;
            }
        }
    });

    let evm_big = AgievmOnchainClient::new(format!("http://{big_addr}"), addrs).unwrap();
    let evm_big_err = evm_big
        .eth_chain_id()
        .await
        .expect_err("AgievmOnchainClient deve rejeitar resposta oversized");
    assert!(
        matches!(
            evm_big_err,
            OnchainClientError::ResponseTooLarge {
                max_bytes: MAX_RPC_RESPONSE_BYTES
            }
        ),
        "esperado ResponseTooLarge em EVM, obtido: {evm_big_err:?}"
    );

    let sol_big =
        SolanaMmrAnchorClient::new(ARKHE_VERIFY_PROGRAM_ID, Some(format!("http://{big_addr}")))
            .unwrap();
    let sol_big_err = sol_big
        .send_signed_transaction("AAAA")
        .await
        .expect_err("SolanaMmrAnchorClient deve rejeitar resposta oversized");
    assert!(
        matches!(
            sol_big_err,
            OnchainClientError::ResponseTooLarge {
                max_bytes: MAX_RPC_RESPONSE_BYTES
            }
        ),
        "esperado ResponseTooLarge em Solana, obtido: {sol_big_err:?}"
    );
    let _ = big_task.await;
}

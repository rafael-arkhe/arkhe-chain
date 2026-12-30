//! Testes de integração e consumidor do plano P4 (Armazenamento Distribuído):
//! cifragem AEAD client-side (`XChaCha20-Poly1305`), pinning real em IPFS Kubo
//! (`/api/v0/add`, `/api/v0/pin/add`, `/api/v0/cat`) e verificação de deal/prova
//! Filecoin via Lotus JSON-RPC (`I-07`, `I-08`, `P2P-AC16`, `P2P-AC17`, `P2P-AC18`).

use arkhe_p2p::{
    p4_storage::{
        hash_merkle_pair, map_kubo_error, open_encrypted_payload, reject_raw_plaintext_upload,
        seal_encrypted_payload_with_nonce, DealVerdict, EncryptedStorageEnvelope,
        FilecoinDealQuery, FilecoinProofVerifier, IpfsPinningClient, KuboIpfsClient,
        LotusFilecoinProofVerifier, MerkleInclusionProof, MerkleSide, MerkleStep,
        P4EncryptedStorageClient, P4StorageError, PinStatus, AEAD_ALG_XCHACHA20_POLY1305,
        DEFAULT_MAX_STORAGE_BYTES, ENVELOPE_VERSION, MAX_JSON_RESPONSE_BYTES,
    },
    EndpointPolicy, Error,
};
use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Mutex,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const SAMPLE_PIECE_CID: &str = "baga6ea4seaqao7s73y24kcutaosvacpdjgfe5pw76ooefnyqw4ynr3d2y6x2mpq";

struct LoopbackHttpState {
    blobs: Mutex<HashMap<String, Vec<u8>>>,
    pinned: Mutex<Vec<String>>,
    tamper_cat_bit: AtomicBool,
    requests_received: AtomicUsize,
}

async fn read_http_request(
    socket: &mut tokio::net::TcpStream,
) -> Option<(String, String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = socket.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }

    let header_str = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = header_str.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();

    let mut content_length: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
    }

    while buf.len() < header_end + content_length {
        let n = socket.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }

    let body = buf[header_end..header_end + content_length].to_vec();
    Some((method, path, body))
}

fn extract_multipart_file(body: &[u8]) -> Option<Vec<u8>> {
    let header_sep = body.windows(4).position(|w| w == b"\r\n\r\n")?;
    let rest = &body[header_sep + 4..];
    let tail_pos = rest.windows(4).rposition(|w| w == b"\r\n--")?;
    Some(rest[..tail_pos].to_vec())
}

fn query_arg(path: &str, key: &str) -> Option<String> {
    let (_, query) = path.split_once('?')?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v.to_string());
            }
        }
    }
    None
}

async fn write_http_response(
    socket: &mut tokio::net::TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = socket.write_all(header.as_bytes()).await;
    let _ = socket.write_all(body).await;
    let _ = socket.shutdown().await;
}

async fn spawn_loopback_kubo_server() -> (String, Arc<LoopbackHttpState>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(LoopbackHttpState {
        blobs: Mutex::new(HashMap::new()),
        pinned: Mutex::new(Vec::new()),
        tamper_cat_bit: AtomicBool::new(false),
        requests_received: AtomicUsize::new(0),
    });

    let server_state = Arc::clone(&state);
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&server_state);
            tokio::spawn(async move {
                let Some((_method, path, body)) = read_http_request(&mut socket).await else {
                    return;
                };
                st.requests_received.fetch_add(1, Ordering::SeqCst);

                if path.starts_with("/api/v0/add") {
                    let Some(file_bytes) = extract_multipart_file(&body) else {
                        write_http_response(&mut socket, "400 Bad Request", "text/plain", b"bad")
                            .await;
                        return;
                    };
                    let digest = hex::encode(blake3::hash(&file_bytes).as_bytes());
                    let cid = format!("bafkrei{}", &digest[..32]);
                    let size = file_bytes.len();
                    st.blobs.lock().unwrap().insert(cid.clone(), file_bytes);
                    let json = format!(r#"{{"Hash":"{cid}","Size":"{size}"}}"#);
                    write_http_response(&mut socket, "200 OK", "application/json", json.as_bytes())
                        .await;
                } else if path.starts_with("/api/v0/pin/add") {
                    let Some(cid) = query_arg(&path, "arg") else {
                        write_http_response(&mut socket, "400 Bad Request", "text/plain", b"arg")
                            .await;
                        return;
                    };
                    st.pinned.lock().unwrap().push(cid.clone());
                    let json = format!(r#"{{"Pins":["{cid}"]}}"#);
                    write_http_response(&mut socket, "200 OK", "application/json", json.as_bytes())
                        .await;
                } else if path.starts_with("/api/v0/cat") {
                    let Some(cid) = query_arg(&path, "arg") else {
                        write_http_response(&mut socket, "400 Bad Request", "text/plain", b"arg")
                            .await;
                        return;
                    };
                    let maybe = st.blobs.lock().unwrap().get(&cid).cloned();
                    match maybe {
                        Some(mut bytes) => {
                            if st.tamper_cat_bit.load(Ordering::SeqCst) && !bytes.is_empty() {
                                bytes[0] ^= 0x01;
                            }
                            write_http_response(
                                &mut socket,
                                "200 OK",
                                "application/octet-stream",
                                &bytes,
                            )
                            .await;
                        }
                        None => {
                            write_http_response(
                                &mut socket,
                                "404 Not Found",
                                "text/plain",
                                b"missing",
                            )
                            .await;
                        }
                    }
                } else {
                    write_http_response(&mut socket, "404 Not Found", "text/plain", b"unknown")
                        .await;
                }
            });
        }
    });

    (format!("http://127.0.0.1:{}", addr.port()), state)
}

async fn spawn_loopback_lotus_rpc(response_json: String) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let payload = Arc::new(response_json);

    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let body = Arc::clone(&payload);
            tokio::spawn(async move {
                let Some((_method, _path, _req_body)) = read_http_request(&mut socket).await else {
                    return;
                };
                write_http_response(&mut socket, "200 OK", "application/json", body.as_bytes())
                    .await;
            });
        }
    });

    format!("http://127.0.0.1:{}/rpc/v0", addr.port())
}

fn build_valid_merkle_proof(leaf_blake3: &str) -> MerkleInclusionProof {
    let leaf: [u8; 32] = hex::decode(leaf_blake3).unwrap().try_into().unwrap();
    let sibling_right = [0x5au8; 32];
    let parent = hash_merkle_pair(&leaf, &sibling_right);
    let sibling_left = [0xa5u8; 32];
    let root = hash_merkle_pair(&sibling_left, &parent);

    MerkleInclusionProof {
        leaf_blake3: leaf_blake3.to_string(),
        inclusion_root: hex::encode(root),
        path: vec![
            MerkleStep {
                sibling_hex: hex::encode(sibling_right),
                side: MerkleSide::Right,
            },
            MerkleStep {
                sibling_hex: hex::encode(sibling_left),
                side: MerkleSide::Left,
            },
        ],
    }
}

/// Teste negativo/consumidor obrigatório do Guardrail Mecânico #1 (`I-07`, `I-08`, `P2P-AC16`, `P2P-AC17`):
/// falha imediatamente se a cifragem AEAD client-side, o bloqueio de texto claro ou a checagem
/// BLAKE3 forem removidos ou enfraquecidos.
#[tokio::test]
async fn test_rejects_unencrypted_upload_and_tampered_ciphertext() {
    let (kubo_url, kubo_state) = spawn_loopback_kubo_server().await;
    let policy = EndpointPolicy {
        allow_cleartext_loopback: true,
    };
    let kubo = KuboIpfsClient::new(&kubo_url, policy, DEFAULT_MAX_STORAGE_BYTES).unwrap();

    let plaintext = b"arkhe-p4-sensitive-weight-shard-must-never-leave-client-in-cleartext";
    let pt_blake3 = hex::encode(blake3::hash(plaintext).as_bytes());

    // 1. Upload direto em texto claro deve ser bloqueado (`I-07`).
    let raw_err = reject_raw_plaintext_upload(plaintext).unwrap_err();
    assert!(matches!(
        raw_err,
        P4StorageError::PlaintextUploadForbidden { .. }
    ));

    // 2. Tentativa de enviar envelope sem cifragem (ciphertext == plaintext) deve falhar fechado
    // ANTES de disparar qualquer requisição HTTP ao IPFS Kubo (`I-07`).
    let unencrypted_envelope = EncryptedStorageEnvelope {
        version: ENVELOPE_VERSION,
        aead_alg: AEAD_ALG_XCHACHA20_POLY1305.to_string(),
        nonce: "11".repeat(24),
        ciphertext_blake3: pt_blake3.clone(),
        plaintext_blake3: pt_blake3.clone(),
        cid: String::new(),
        pin_status: PinStatus::Unpinned,
        filecoin_deal_proof: None,
    };
    let err = kubo
        .add_and_pin_encrypted(&unencrypted_envelope, plaintext)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        P4StorageError::PlaintextUploadForbidden { .. }
    ));
    assert_eq!(
        kubo_state.requests_received.load(Ordering::SeqCst),
        0,
        "nenhuma requisição HTTP pode ser enviada ao Kubo para payload em texto claro"
    );

    // 3. Tentativa de upload sem `plaintext_blake3` ou com algoritmo diferente deve falhar fechado.
    let missing_pt_digest = EncryptedStorageEnvelope {
        version: ENVELOPE_VERSION,
        aead_alg: AEAD_ALG_XCHACHA20_POLY1305.to_string(),
        nonce: "22".repeat(24),
        ciphertext_blake3: "aa".repeat(32),
        plaintext_blake3: String::new(),
        cid: String::new(),
        pin_status: PinStatus::Unpinned,
        filecoin_deal_proof: None,
    };
    let err_missing = kubo
        .add_and_pin_encrypted(&missing_pt_digest, &[0u8; 32])
        .await
        .unwrap_err();
    assert!(matches!(
        err_missing,
        P4StorageError::PlaintextUploadForbidden { .. }
    ));
    assert_eq!(kubo_state.requests_received.load(Ordering::SeqCst), 0);

    // 4. Fluxo positivo: cifrar no cliente com XChaCha20-Poly1305, enviar/pinar e verificar que
    // o nó Kubo recebeu apenas ciphertext (jamais plaintext) e que a decifragem recupera os bytes.
    let key = [0x42u8; 32];
    let nonce = [0x24u8; 24];
    let (mut envelope, ciphertext) =
        seal_encrypted_payload_with_nonce(&key, &nonce, plaintext).unwrap();
    assert_ne!(envelope.ciphertext_blake3, envelope.plaintext_blake3);
    assert_ne!(ciphertext.as_slice(), plaintext);

    let receipt = kubo
        .add_and_pin_encrypted(&envelope, &ciphertext)
        .await
        .unwrap();
    assert_eq!(receipt.pin_status, PinStatus::Pinned);
    envelope.cid = receipt.cid.clone();
    envelope.pin_status = receipt.pin_status;

    // Confirma no servidor Kubo que o blob armazenado não contém o texto claro.
    let stored_blob = kubo_state
        .blobs
        .lock()
        .unwrap()
        .get(&envelope.cid)
        .cloned()
        .unwrap();
    assert_eq!(stored_blob, ciphertext);
    assert!(!stored_blob.windows(plaintext.len()).any(|w| w == plaintext));

    // Download íntegro + decifragem AEAD + verificação BLAKE3 de plaintext.
    let fetched = kubo.fetch_verified_ciphertext(&envelope).await.unwrap();
    let recovered = open_encrypted_payload(&key, &envelope, &fetched).unwrap();
    assert_eq!(recovered.as_slice(), plaintext);

    // 5. Adulteração de 1 único bit no ciphertext servido pelo Kubo deve falhar com DigestMismatch (`I-08`).
    kubo_state.tamper_cat_bit.store(true, Ordering::SeqCst);
    let tamper_err = kubo.fetch_verified_ciphertext(&envelope).await.unwrap_err();
    assert!(matches!(
        tamper_err,
        P4StorageError::DigestMismatch {
            context: "ciphertext_download",
            ..
        }
    ));

    // 6. Mesmo se alguém tentar decifrar um ciphertext adulterado com digest forjado no envelope,
    // a autenticação Poly1305 AEAD falha fechado (`AeadFailure`).
    let mut forged_ct = ciphertext.clone();
    forged_ct[0] ^= 0x01;
    let mut forged_env = envelope.clone();
    forged_env.ciphertext_blake3 = hex::encode(blake3::hash(&forged_ct).as_bytes());
    let aead_err = open_encrypted_payload(&key, &forged_env, &forged_ct).unwrap_err();
    assert_eq!(aead_err, P4StorageError::AeadFailure);
}

/// Testa verificação ponta a ponta de prova de deal Filecoin via Lotus JSON-RPC (`P2P-AC18`):
/// caminho positivo (`VERIFIED`), deal pendente (`HOLD`) e deal punido / PieceCID divergente /
/// prova Merkle adulterada (`REJECT`).
#[tokio::test]
async fn test_p4_e2e_kubo_and_filecoin_deal_proof_verification() {
    let (kubo_url, _kubo_state) = spawn_loopback_kubo_server().await;
    let policy = EndpointPolicy {
        allow_cleartext_loopback: true,
    };

    // 1. Cenário positivo: deal ativo (SectorStartEpoch > 0), não punido (SlashEpoch == -1),
    // PieceCID válido e prova Merkle íntegra.
    let verified_rpc_json = format!(
        r#"{{
            "jsonrpc": "2.0",
            "id": 1,
            "result": {{
                "Proposal": {{
                    "PieceCID": {{ "/": "{SAMPLE_PIECE_CID}" }},
                    "PieceSize": 2048,
                    "VerifiedDeal": true,
                    "Client": "f1arkheclient0001",
                    "Provider": "f012345",
                    "EndEpoch": 500000
                }},
                "State": {{
                    "SectorStartEpoch": 1200,
                    "SlashEpoch": -1
                }}
            }}
        }}"#
    );
    let lotus_ok_url = spawn_loopback_lotus_rpc(verified_rpc_json).await;
    let kubo = KuboIpfsClient::new(&kubo_url, policy, DEFAULT_MAX_STORAGE_BYTES).unwrap();
    let lotus_ok = LotusFilecoinProofVerifier::new(&lotus_ok_url, policy, None).unwrap();
    let client = P4EncryptedStorageClient::new(kubo, lotus_ok);

    let key = [0x77u8; 32];
    let plaintext = b"arkhe-p4-filecoin-deal-verified-artifact";
    let mut envelope = client.encrypt_and_store(&key, plaintext).await.unwrap();
    assert_eq!(envelope.pin_status, PinStatus::Pinned);
    assert!(!envelope.cid.is_empty());

    let valid_proof = build_valid_merkle_proof(&envelope.ciphertext_blake3);
    let query = FilecoinDealQuery {
        deal_id: 4242,
        expected_piece_cid: SAMPLE_PIECE_CID.to_string(),
        expected_piece_size: Some(2048),
        expected_provider: Some("f012345".to_string()),
        current_epoch: Some(10_000),
        inclusion_proof: Some(valid_proof.clone()),
    };

    let deal_proof = client
        .verify_and_attach_deal_proof(&mut envelope, &query)
        .await
        .unwrap();
    assert_eq!(deal_proof.verdict, DealVerdict::Verified);
    assert_eq!(deal_proof.deal_id, 4242);
    assert_eq!(deal_proof.piece_cid, SAMPLE_PIECE_CID);
    assert!(envelope.filecoin_deal_proof.is_some());

    let decrypted = client.fetch_and_decrypt(&key, &envelope).await.unwrap();
    assert_eq!(decrypted.as_slice(), plaintext);

    // 2. Cenário negativo HOLD: prova de inclusão Merkle ausente.
    let missing_inclusion_query = FilecoinDealQuery {
        inclusion_proof: None,
        ..query.clone()
    };
    let lotus_verifier = LotusFilecoinProofVerifier::new(&lotus_ok_url, policy, None).unwrap();
    let err_missing_inc = lotus_verifier
        .verify_deal_proof(&envelope, &missing_inclusion_query)
        .await
        .unwrap_err();
    assert!(matches!(
        err_missing_inc,
        P4StorageError::UnverifiedDealProof {
            verdict: DealVerdict::Hold,
            ..
        }
    ));

    // 3. Cenário negativo HOLD: deal ainda não selado (SectorStartEpoch == -1).
    let pending_rpc_json = format!(
        r#"{{
            "jsonrpc": "2.0",
            "id": 1,
            "result": {{
                "Proposal": {{
                    "PieceCID": {{ "/": "{SAMPLE_PIECE_CID}" }},
                    "PieceSize": 2048,
                    "VerifiedDeal": true,
                    "Client": "f1arkheclient0001",
                    "Provider": "f012345",
                    "EndEpoch": 500000
                }},
                "State": {{
                    "SectorStartEpoch": -1,
                    "SlashEpoch": -1
                }}
            }}
        }}"#
    );
    let lotus_pending_url = spawn_loopback_lotus_rpc(pending_rpc_json).await;
    let lotus_pending = LotusFilecoinProofVerifier::new(&lotus_pending_url, policy, None).unwrap();
    let err_pending = lotus_pending
        .verify_deal_proof(&envelope, &query)
        .await
        .unwrap_err();
    assert!(matches!(
        err_pending,
        P4StorageError::UnverifiedDealProof {
            verdict: DealVerdict::Hold,
            ..
        }
    ));

    // 4. Cenário negativo REJECT: deal punido (SlashEpoch >= 0).
    let slashed_rpc_json = format!(
        r#"{{
            "jsonrpc": "2.0",
            "id": 1,
            "result": {{
                "Proposal": {{
                    "PieceCID": {{ "/": "{SAMPLE_PIECE_CID}" }},
                    "PieceSize": 2048,
                    "VerifiedDeal": true,
                    "Client": "f1arkheclient0001",
                    "Provider": "f012345",
                    "EndEpoch": 500000
                }},
                "State": {{
                    "SectorStartEpoch": 1200,
                    "SlashEpoch": 2500
                }}
            }}
        }}"#
    );
    let lotus_slashed_url = spawn_loopback_lotus_rpc(slashed_rpc_json).await;
    let lotus_slashed = LotusFilecoinProofVerifier::new(&lotus_slashed_url, policy, None).unwrap();
    let err_slashed = lotus_slashed
        .verify_deal_proof(&envelope, &query)
        .await
        .unwrap_err();
    assert!(matches!(
        err_slashed,
        P4StorageError::UnverifiedDealProof {
            verdict: DealVerdict::Reject,
            ..
        }
    ));

    // 5. Cenário negativo REJECT: prova Merkle adulterada.
    let mut bad_merkle = valid_proof;
    bad_merkle.inclusion_root = "00".repeat(32);
    let bad_merkle_query = FilecoinDealQuery {
        inclusion_proof: Some(bad_merkle),
        ..query
    };
    let err_merkle = lotus_verifier
        .verify_deal_proof(&envelope, &bad_merkle_query)
        .await
        .unwrap_err();
    assert!(matches!(
        err_merkle,
        P4StorageError::UnverifiedDealProof {
            verdict: DealVerdict::Reject,
            ..
        }
    ));
}

/// Verifica vetor determinístico canônico XChaCha20-Poly1305 para garantir paridade bit-a-bit
/// com a implementação TypeScript em `@arkhe/omninode-client-js`.
#[test]
fn test_xchacha20_poly1305_canonical_vector_parity() {
    let key: [u8; 32] = core::array::from_fn(|i| i as u8);
    let nonce: [u8; 24] = core::array::from_fn(|i| (0x40 + i) as u8);
    let plaintext = b"arkhe-p4-cross-language-aead-vector";

    let (envelope, ciphertext) =
        seal_encrypted_payload_with_nonce(&key, &nonce, plaintext).unwrap();
    let recovered = open_encrypted_payload(&key, &envelope, &ciphertext).unwrap();
    assert_eq!(recovered.as_slice(), plaintext);
    assert_eq!(ciphertext.len(), plaintext.len() + 16);

    // Imprime em caso de --nocapture e fixa invariantes determinísticas do vetor
    // (paridade bit-a-bit com `@arkhe/omninode-client-js`).
    assert_eq!(
        hex::encode(&ciphertext),
        "b54b6e18b5cd0922a297f5d1dcef48fef3d4cab1723e36b70b549c21247246f36296706f1b931554a353628968d7ec61450371"
    );
    assert_eq!(
        envelope.plaintext_blake3,
        "0525fe21fabe4d5b62d63870797c471f25988b7376d0414d9dd7aa70b3ad3124"
    );
    assert_eq!(
        envelope.ciphertext_blake3,
        "dddf8bd21d5534c9a5fb92239fded77608fc3a90fab0726cfa272cfd4e0e1537"
    );
}

struct ProxyEnvGuard {
    saved: Vec<(&'static str, Option<String>)>,
}

impl ProxyEnvGuard {
    fn set(proxy_url: &str) -> Self {
        let proxy_keys = [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ];
        let no_proxy_keys = ["NO_PROXY", "no_proxy"];
        let mut saved = Vec::with_capacity(proxy_keys.len() + no_proxy_keys.len());
        for &k in proxy_keys.iter().chain(no_proxy_keys.iter()) {
            saved.push((k, std::env::var(k).ok()));
        }
        for &k in &no_proxy_keys {
            std::env::remove_var(k);
        }
        for &k in &proxy_keys {
            std::env::set_var(k, proxy_url);
        }
        Self { saved }
    }
}

impl Drop for ProxyEnvGuard {
    fn drop(&mut self) {
        for (k, v) in &self.saved {
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
    }
}

async fn write_streaming_http_response_without_content_length(
    socket: &mut tokio::net::TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) {
    let header =
        format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nConnection: close\r\n\r\n");
    let _ = socket.write_all(header.as_bytes()).await;
    let _ = socket.write_all(body).await;
    let _ = socket.shutdown().await;
}

/// Valida o contrato de mapeamento de erros entre `IpfsKuboClient` (`crate::Error`)
/// e a porta `IpfsPinningClient` (`P4StorageError`).
#[test]
fn test_map_kubo_error_contract_preserves_fail_closed_semantics() {
    assert_eq!(
        map_kubo_error(Error::TooLarge, 4096),
        P4StorageError::PayloadTooLarge { max_bytes: 4096 }
    );
    assert_eq!(
        map_kubo_error(Error::HttpStatus(503), 4096),
        P4StorageError::HttpStatus(503)
    );
    assert_eq!(
        map_kubo_error(Error::IpfsPinningFailed("pin ausente".to_string()), 4096),
        P4StorageError::PinFailed("pin ausente".to_string())
    );
    assert!(matches!(
        map_kubo_error(Error::Timeout, 4096),
        P4StorageError::Transport(_)
    ));
}

/// Teste consumidor obrigatório (Guardrail Mecânico #1):
/// Falha imediatamente se `KuboIpfsClient` ou `LotusFilecoinProofVerifier` deixarem de usar
/// `build_hardened_http_client` (`.no_proxy()` + `SafeEgressResolver`), permitindo desvio
/// via `HTTP_PROXY`/`HTTPS_PROXY` (incluindo vazamento de `Authorization: Bearer`) ou bypass
/// de resolução DNS anti-rebinding.
#[tokio::test]
async fn test_kubo_and_lotus_ignore_proxy_env_and_enforce_safe_egress() {
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let proxy_captured = Arc::new(Mutex::new(Vec::<String>::new()));
    let proxy_hits_bg = Arc::clone(&proxy_hits);
    let proxy_captured_bg = Arc::clone(&proxy_captured);
    let proxy_task = tokio::spawn(async move {
        while let Ok((mut socket, _)) = proxy_listener.accept().await {
            proxy_hits_bg.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            if let Ok(n) = socket.read(&mut buf).await {
                if n > 0 {
                    proxy_captured_bg
                        .lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                }
            }
            let _ = socket
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 10\r\nConnection: close\r\n\r\nproxy-trap",
                )
                .await;
            let _ = socket.shutdown().await;
        }
    });

    let _proxy_guard = ProxyEnvGuard::set(&format!("http://{proxy_addr}"));
    let (kubo_url, _kubo_state) = spawn_loopback_kubo_server().await;
    let verified_rpc_json = format!(
        r#"{{
            "jsonrpc": "2.0",
            "id": 1,
            "result": {{
                "Proposal": {{
                    "PieceCID": {{ "/": "{SAMPLE_PIECE_CID}" }},
                    "PieceSize": 2048,
                    "VerifiedDeal": true,
                    "Client": "f1arkheclient0001",
                    "Provider": "f012345",
                    "EndEpoch": 500000
                }},
                "State": {{
                    "SectorStartEpoch": 1200,
                    "SlashEpoch": -1
                }}
            }}
        }}"#
    );
    let lotus_url = spawn_loopback_lotus_rpc(verified_rpc_json).await;

    let loopback_policy = EndpointPolicy {
        allow_cleartext_loopback: true,
    };
    let kubo = KuboIpfsClient::new(&kubo_url, loopback_policy, DEFAULT_MAX_STORAGE_BYTES).unwrap();
    let secret_token = "arkhe-secret-lotus-bearer-token-do-not-leak";
    let lotus = LotusFilecoinProofVerifier::new(
        &lotus_url,
        loopback_policy,
        Some(secret_token.to_string()),
    )
    .unwrap();

    // 1. Com HTTP_PROXY configurado para o proxy-armadilha, Kubo deve falar direto com o loopback.
    let key = [0x33u8; 32];
    let nonce = [0x12u8; 24];
    let plaintext = b"arkhe-p4-no-proxy-egress-check";
    let (mut envelope, ciphertext) =
        seal_encrypted_payload_with_nonce(&key, &nonce, plaintext).unwrap();
    let receipt = kubo
        .add_and_pin_encrypted(&envelope, &ciphertext)
        .await
        .expect("KuboIpfsClient deve ignorar HTTP_PROXY (.no_proxy()) e alcançar o destino direto");
    envelope.cid = receipt.cid;
    envelope.pin_status = receipt.pin_status;

    let fetched = kubo
        .fetch_verified_ciphertext(&envelope)
        .await
        .expect("KuboIpfsClient::fetch_verified_ciphertext deve ignorar HTTP_PROXY");
    assert_eq!(fetched, ciphertext);

    // 2. Com HTTP_PROXY configurado, Lotus deve falar direto com o endpoint JSON-RPC sem vazar Bearer.
    let query = FilecoinDealQuery {
        deal_id: 9001,
        expected_piece_cid: SAMPLE_PIECE_CID.to_string(),
        expected_piece_size: Some(2048),
        expected_provider: Some("f012345".to_string()),
        current_epoch: Some(10_000),
        inclusion_proof: Some(build_valid_merkle_proof(&envelope.ciphertext_blake3)),
    };
    let proof = lotus
        .verify_deal_proof(&envelope, &query)
        .await
        .expect("LotusFilecoinProofVerifier deve ignorar HTTP_PROXY (.no_proxy())");
    assert_eq!(proof.verdict, DealVerdict::Verified);

    // 3. Em modo estrito (sem loopback), HTTPS_PROXY não pode interceptar nem contornar
    // a resolução DNS fail-closed do SafeEgressResolver.
    let strict_policy = EndpointPolicy {
        allow_cleartext_loopback: false,
    };
    let strict_kubo = KuboIpfsClient::new(
        "https://kubo-rebinding.invalid:5001",
        strict_policy,
        DEFAULT_MAX_STORAGE_BYTES,
    )
    .unwrap();
    assert!(
        strict_kubo
            .add_and_pin_encrypted(&envelope, &ciphertext)
            .await
            .is_err(),
        "KuboIpfsClient em modo estrito deve falhar fechado na resolução DNS sem usar HTTPS_PROXY"
    );

    let strict_lotus = LotusFilecoinProofVerifier::new(
        "https://lotus-rebinding.invalid:1234/rpc/v0",
        strict_policy,
        Some(secret_token.to_string()),
    )
    .unwrap();
    assert!(
        strict_lotus
            .verify_deal_proof(&envelope, &query)
            .await
            .is_err(),
        "LotusFilecoinProofVerifier em modo estrito deve falhar fechado sem usar HTTPS_PROXY"
    );

    // 4. Quando o ambiente resolve `ip6-localhost` ou `ip6-loopback` para `::1`, comprova que
    // `SafeEgressResolver` bloqueia DNS rebinding para loopback antes de abrir socket TCP.
    if let Ok(v6_listener) = TcpListener::bind("[::1]:0").await {
        let v6_port = v6_listener.local_addr().unwrap().port();
        let mut rebind_host = None;
        for candidate in ["ip6-localhost", "ip6-loopback"] {
            if tokio::net::lookup_host((candidate, v6_port))
                .await
                .ok()
                .and_then(|mut it| it.next())
                .is_some_and(|a| a.ip().is_loopback())
            {
                rebind_host = Some(candidate);
                break;
            }
        }
        if let Some(host) = rebind_host {
            let v6_hits = Arc::new(AtomicUsize::new(0));
            let v6_hits_bg = Arc::clone(&v6_hits);
            let v6_task = tokio::spawn(async move {
                while let Ok((_socket, _)) = v6_listener.accept().await {
                    v6_hits_bg.fetch_add(1, Ordering::SeqCst);
                }
            });

            let rebind_kubo = KuboIpfsClient::new(
                &format!("https://{host}:{v6_port}"),
                strict_policy,
                DEFAULT_MAX_STORAGE_BYTES,
            )
            .unwrap();
            let mut fresh_env = envelope.clone();
            fresh_env.cid.clear();
            let kubo_rebind_err = rebind_kubo
                .add_and_pin_encrypted(&fresh_env, &ciphertext)
                .await
                .unwrap_err();
            assert!(
                matches!(kubo_rebind_err, P4StorageError::Transport(_)),
                "KuboIpfsClient deve falhar fechado ao resolver IP loopback em modo estrito: {kubo_rebind_err:?}"
            );

            let rebind_lotus = LotusFilecoinProofVerifier::new(
                &format!("https://{host}:{v6_port}/rpc/v0"),
                strict_policy,
                Some(secret_token.to_string()),
            )
            .unwrap();
            let lotus_rebind_err = rebind_lotus
                .verify_deal_proof(&envelope, &query)
                .await
                .unwrap_err();
            assert!(
                matches!(
                    lotus_rebind_err,
                    P4StorageError::UnverifiedDealProof {
                        verdict: DealVerdict::Hold,
                        ..
                    }
                ),
                "LotusFilecoinProofVerifier deve falhar fechado ao resolver IP loopback em modo estrito: {lotus_rebind_err:?}"
            );
            assert_eq!(
                v6_hits.load(Ordering::SeqCst),
                0,
                "SafeEgressResolver deve bloquear conexão antes de abrir socket TCP para IP loopback/privado"
            );
            v6_task.abort();
        }
    }

    assert_eq!(
        proxy_hits.load(Ordering::SeqCst),
        0,
        "nenhuma requisição Kubo ou Lotus pode ser desviada para HTTP_PROXY/HTTPS_PROXY"
    );
    let captured_all = proxy_captured.lock().unwrap().join("\n");
    assert!(
        !captured_all.contains(secret_token) && !captured_all.contains("Authorization"),
        "nenhum cabeçalho Authorization: Bearer pode vazar ao proxy armadilha"
    );
    proxy_task.abort();
}

/// Teste consumidor obrigatório (Guardrail Mecânico #1):
/// Falha imediatamente se `/api/v0/add`, `/api/v0/pin/add` ou `Filecoin.StateMarketStorageDeal`
/// voltarem a ler respostas JSON ilimitadas com `.bytes().await` em vez de leitura limitada.
#[tokio::test]
async fn test_kubo_and_lotus_reject_oversized_json_responses() {
    let policy = EndpointPolicy {
        allow_cleartext_loopback: true,
    };
    let key = [0x55u8; 32];
    let nonce = [0x66u8; 24];
    let plaintext = b"arkhe-p4-bounded-json-response-check";
    let (envelope, ciphertext) =
        seal_encrypted_payload_with_nonce(&key, &nonce, plaintext).unwrap();

    let oversize_pad = "a".repeat(MAX_JSON_RESPONSE_BYTES + 4096);

    // 1. Resposta JSON oversized em /api/v0/add (sem Content-Length, via streaming) deve falhar fechado.
    let add_oversize_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let add_oversize_addr = add_oversize_listener.local_addr().unwrap();
    let pad_for_add = oversize_pad.clone();
    let add_task = tokio::spawn(async move {
        if let Ok((mut socket, _)) = add_oversize_listener.accept().await {
            let _ = read_http_request(&mut socket).await;
            let body = format!(
                r#"{{"Hash":"bafkrei0123456789abcdef0123456789abcdef","Size":"48","Padding":"{pad_for_add}"}}"#
            );
            write_streaming_http_response_without_content_length(
                &mut socket,
                "200 OK",
                "application/json",
                body.as_bytes(),
            )
            .await;
        }
    });
    let kubo_add_oversize = KuboIpfsClient::new(
        &format!("http://{add_oversize_addr}"),
        policy,
        DEFAULT_MAX_STORAGE_BYTES,
    )
    .unwrap();
    let add_err = kubo_add_oversize
        .add_and_pin_encrypted(&envelope, &ciphertext)
        .await
        .unwrap_err();
    assert!(
        matches!(add_err, P4StorageError::PayloadTooLarge { .. }),
        "resposta JSON oversized em /api/v0/add deve falhar com PayloadTooLarge, obtido: {add_err:?}"
    );
    add_task.abort();

    // 2. Resposta JSON oversized em /api/v0/pin/add deve falhar fechado.
    let pin_oversize_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pin_oversize_addr = pin_oversize_listener.local_addr().unwrap();
    let pad_for_pin = oversize_pad.clone();
    let pin_task = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut socket, _)) = pin_oversize_listener.accept().await else {
                break;
            };
            let Some((_method, path, _body)) = read_http_request(&mut socket).await else {
                continue;
            };
            if path.starts_with("/api/v0/add") {
                let json = r#"{"Hash":"bafkrei0123456789abcdef0123456789abcdef","Size":"48"}"#;
                write_http_response(&mut socket, "200 OK", "application/json", json.as_bytes())
                    .await;
            } else if path.starts_with("/api/v0/pin/add") {
                let json = format!(
                    r#"{{"Pins":["bafkrei0123456789abcdef0123456789abcdef"],"Padding":"{pad_for_pin}"}}"#
                );
                write_http_response(&mut socket, "200 OK", "application/json", json.as_bytes())
                    .await;
            }
        }
    });
    let kubo_pin_oversize = KuboIpfsClient::new(
        &format!("http://{pin_oversize_addr}"),
        policy,
        DEFAULT_MAX_STORAGE_BYTES,
    )
    .unwrap();
    let pin_err = kubo_pin_oversize
        .add_and_pin_encrypted(&envelope, &ciphertext)
        .await
        .unwrap_err();
    assert!(
        matches!(pin_err, P4StorageError::PayloadTooLarge { .. }),
        "resposta JSON oversized em /api/v0/pin/add deve falhar com PayloadTooLarge, obtido: {pin_err:?}"
    );
    pin_task.abort();

    // 3. Resposta JSON-RPC oversized em Filecoin.StateMarketStorageDeal deve falhar fechado (Reject).
    let oversized_lotus_json = format!(
        r#"{{
            "jsonrpc": "2.0",
            "id": 1,
            "result": {{
                "Proposal": {{
                    "PieceCID": {{ "/": "{SAMPLE_PIECE_CID}" }},
                    "PieceSize": 2048,
                    "VerifiedDeal": true,
                    "Client": "f1arkheclient0001",
                    "Provider": "f012345",
                    "EndEpoch": 500000
                }},
                "State": {{
                    "SectorStartEpoch": 1200,
                    "SlashEpoch": -1
                }}
            }},
            "padding": "{oversize_pad}"
        }}"#
    );
    let lotus_oversize_url = spawn_loopback_lotus_rpc(oversized_lotus_json).await;
    let lotus_oversize =
        LotusFilecoinProofVerifier::new(&lotus_oversize_url, policy, None).unwrap();
    let query = FilecoinDealQuery {
        deal_id: 7777,
        expected_piece_cid: SAMPLE_PIECE_CID.to_string(),
        expected_piece_size: Some(2048),
        expected_provider: Some("f012345".to_string()),
        current_epoch: Some(10_000),
        inclusion_proof: Some(build_valid_merkle_proof(&envelope.ciphertext_blake3)),
    };
    let lotus_err = lotus_oversize
        .verify_deal_proof(&envelope, &query)
        .await
        .unwrap_err();
    assert!(
        matches!(
            lotus_err,
            P4StorageError::UnverifiedDealProof {
                verdict: DealVerdict::Reject,
                ..
            }
        ),
        "resposta JSON-RPC oversized do Lotus deve falhar fechado com DealVerdict::Reject, obtido: {lotus_err:?}"
    );
}

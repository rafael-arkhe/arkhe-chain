//! Testes de integração e consumidor do plano P4 (Armazenamento Distribuído):
//! cifragem AEAD client-side (`XChaCha20-Poly1305`), pinning real em IPFS Kubo
//! (`/api/v0/add`, `/api/v0/pin/add`, `/api/v0/cat`) e verificação de deal/prova
//! Filecoin via Lotus JSON-RPC (`I-07`, `I-08`, `P2P-AC16`, `P2P-AC17`, `P2P-AC18`).

use arkhe_p2p::{
    p4_storage::{
        hash_merkle_pair, open_encrypted_payload, reject_raw_plaintext_upload,
        seal_encrypted_payload_with_nonce, DealVerdict, EncryptedStorageEnvelope,
        FilecoinDealQuery, FilecoinProofVerifier, IpfsPinningClient, KuboIpfsClient,
        LotusFilecoinProofVerifier, MerkleInclusionProof, MerkleSide, MerkleStep,
        P4EncryptedStorageClient, P4StorageError, PinStatus, AEAD_ALG_XCHACHA20_POLY1305,
        DEFAULT_MAX_STORAGE_BYTES, ENVELOPE_VERSION,
    },
    EndpointPolicy,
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

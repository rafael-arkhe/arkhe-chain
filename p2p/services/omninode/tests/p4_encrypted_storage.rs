//! Testes de consumidor e negativos *fail-closed* do plano P4 no armazenamento SQLite WAL
//! do OmniNode (`I-07` / `I-08` / `P2P-AC16..AC18`).
//!
//! Valida que o `ChunkStore` / `ChunkStorage` conectado ao codec único
//! [`arkhe_p2p::XChaCha20Poly1305ChunkCodec`] (compatível com `omninode-client-js`):
//! 1. Rejeita qualquer tentativa de persistir texto claro ou envelope sem AEAD válido;
//! 2. Persiste e recupera chunks cifrados `XChaCha20-Poly1305` com durabilidade SQLite WAL;
//! 3. Detecta e rejeita *fail-closed* corrupção de ciphertext (divergência de digest `BLAKE3-256`)
//!    e adulteração de envelope/tag Poly1305 mesmo se o digest externo for forjado em disco;
//! 4. Mantém o adaptador Filecoin Fase 4B (Lotus/Boost) *fail-closed* (`HOLD`) atrás de flag explícita.

use arkhe_omninode_client::CidV1;
use arkhe_p2p::{
    p4_storage::{
        seal_encrypted_payload, DealVerdict, EncryptedStorageEnvelope, FilecoinDealQuery,
        FilecoinPhase4bConfig, FilecoinProofVerifier, GatedFilecoinProofVerifier, P4StorageError,
        PinStatus, AEAD_ALG_XCHACHA20_POLY1305, ENVELOPE_VERSION, XCHACHA20_KEY_BYTES,
        XCHACHA20_NONCE_BYTES,
    },
    EncryptedChunkCodec, EndpointPolicy, XChaCha20Poly1305ChunkCodec,
};
use omninode_service::storage::{ChunkStorage, ChunkStorageError};
use rusqlite::{params, Connection};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

fn unique_temp_db(label: &str) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-omninode-p4-{label}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("relógio do sistema válido")
            .as_nanos()
    ));
    let db_path = dir.join("omninode_p4.db");
    (dir, db_path)
}

/// Teste de consumidor negativo obrigatório:
/// Se a validação de envelope AEAD ou integridade por digest `BLAKE3-256` for removida do
/// `ChunkStore` do OmniNode, este teste falha imediatamente.
#[tokio::test]
async fn neg_omninode_rejects_plaintext_and_corrupted_aead_chunk() {
    let (dir, db_path) = unique_temp_db("reject-plaintext-and-corrupted");
    let codec: Arc<dyn EncryptedChunkCodec> = Arc::new(XChaCha20Poly1305ChunkCodec);
    let storage = ChunkStorage::open_encrypted(&db_path, Arc::clone(&codec))
        .expect("abrir ChunkStorage SQLite WAL em modo P4 cifrado");

    let key = [0x3Cu8; XCHACHA20_KEY_BYTES];
    let wrong_key = [0xC3u8; XCHACHA20_KEY_BYTES];
    let plaintext = b"evidencia-confidencial-p4-omninode-nunca-em-claro";
    let plain_cid = CidV1::from_bytes(plaintext);

    // 1. Escrita direta em texto claro deve falhar fechada e não gravar nada no SQLite.
    let err_plaintext = storage
        .put(plain_cid.clone(), plaintext.to_vec())
        .expect_err("ChunkStorage P4 deve rejeitar payload em texto claro");
    assert!(
        matches!(err_plaintext, ChunkStorageError::EncryptedChunkRejected(_)),
        "esperado EncryptedChunkRejected para texto claro, obtido: {err_plaintext:?}"
    );
    assert_eq!(
        storage.get(&plain_cid).expect("consulta após rejeição"),
        None,
        "nenhum byte em claro pode ser persistido após rejeição fail-closed"
    );

    // 2. Envelope forjado com algoritmo inválido ("none") ou digest idêntico ao plaintext
    //    deve ser rejeitado antes da persistência.
    let (ref_env, _) = codec
        .seal_chunk_with_nonce(&key, &[0x11u8; XCHACHA20_NONCE_BYTES], plaintext)
        .expect("obter digest BLAKE3 de referência");
    let plain_b3 = ref_env.plaintext_blake3;
    let forged_unencrypted_env = EncryptedStorageEnvelope {
        version: ENVELOPE_VERSION,
        aead_alg: "none".to_string(),
        nonce: hex::encode([0x11u8; XCHACHA20_NONCE_BYTES]),
        ciphertext_blake3: plain_b3.clone(),
        plaintext_blake3: plain_b3,
        cid: String::new(),
        pin_status: PinStatus::Unpinned,
        filecoin_deal_proof: None,
    };
    let err_unencrypted_env = storage
        .put_encrypted(plain_cid.clone(), &forged_unencrypted_env, plaintext)
        .expect_err("envelope sem XChaCha20-Poly1305 deve ser rejeitado");
    assert!(matches!(
        err_unencrypted_env,
        ChunkStorageError::EncryptedChunkRejected(_)
    ));

    // 3. Chunk cifrado legítimo (`XChaCha20-Poly1305` + `BLAKE3-256`) é aceito,
    //    sobrevive a reinício do SQLite WAL e decifra exatamente para o plaintext original.
    let sealed_env = storage
        .seal_and_put(plain_cid.clone(), &key, plaintext)
        .expect("selagem e persistência P4 válidas devem suceder");
    assert_eq!(sealed_env.aead_alg, AEAD_ALG_XCHACHA20_POLY1305);

    drop(storage);
    let reopened = ChunkStorage::open_encrypted(&db_path, Arc::clone(&codec))
        .expect("reabrir ChunkStorage SQLite WAL em modo P4 cifrado");

    let recovered = reopened
        .open_encrypted_chunk(&plain_cid, &key)
        .expect("leitura e decifragem P4 válidas")
        .expect("chunk P4 deve sobreviver após reinício");
    assert_eq!(recovered, plaintext);

    // Chave incorreta deve falhar na autenticação Poly1305.
    let err_wrong_key = reopened
        .open_encrypted_chunk(&plain_cid, &wrong_key)
        .expect_err("chave incorreta deve falhar na autenticação AEAD");
    assert!(matches!(
        err_wrong_key,
        ChunkStorageError::EncryptedChunkRejected(_)
    ));

    // 4. Corrupção de 1 bit no ciphertext armazenado diretamente no SQLite:
    //    leituras síncronas, assíncronas e `get_encrypted` devem falhar fechadas.
    let cid_str = plain_cid.to_string_repr();
    let original_blob: Vec<u8> = {
        let conn = Connection::open(&db_path).expect("abrir SQLite direto para corrupção");
        let mut blob: Vec<u8> = conn
            .query_row(
                "SELECT data FROM omninode_chunks WHERE cid = ?1",
                params![&cid_str],
                |row| row.get(0),
            )
            .expect("ler blob armazenado");
        let original = blob.clone();
        let last_idx = blob.len() - 1;
        blob[last_idx] ^= 0x01;
        conn.execute(
            "UPDATE omninode_chunks SET data = ?1 WHERE cid = ?2",
            params![&blob, &cid_str],
        )
        .expect("gravar blob corrompido no SQLite");
        original
    };

    let err_corrupted_get = reopened
        .get(&plain_cid)
        .expect_err("get() deve rejeitar chunk com ciphertext corrompido");
    assert!(matches!(
        err_corrupted_get,
        ChunkStorageError::EncryptedChunkRejected(_)
    ));

    let err_corrupted_async = reopened
        .get_by_cid_str_async(cid_str.clone())
        .await
        .expect_err("get_by_cid_str_async() deve rejeitar chunk corrompido");
    assert!(matches!(
        err_corrupted_async,
        ChunkStorageError::EncryptedChunkRejected(_)
    ));

    let err_corrupted_encrypted = reopened
        .get_encrypted(&plain_cid)
        .expect_err("get_encrypted() deve rejeitar divergência de digest BLAKE3");
    assert!(matches!(
        err_corrupted_encrypted,
        ChunkStorageError::EncryptedChunkRejected(_)
    ));

    // 5. Mesmo se um atacante adulterar o ciphertext E recalcular `ciphertext_blake3` no
    //    envelope armazenado em disco, `open_encrypted_chunk()` deve falhar na tag AEAD Poly1305.
    let (mut forged_env, mut forged_ct) = codec
        .decode_and_validate_chunk(&original_blob)
        .expect("decodificar blob original");
    forged_ct[0] ^= 0x80;
    let (forged_ct_digest_env, _) = codec
        .seal_chunk_with_nonce(&key, &[0x22u8; XCHACHA20_NONCE_BYTES], &forged_ct)
        .expect("obter digest BLAKE3 do ciphertext adulterado");
    forged_env.ciphertext_blake3 = forged_ct_digest_env.plaintext_blake3;
    let forged_wire = codec
        .encode_encrypted_chunk(&forged_env, &forged_ct)
        .expect("re-enquadrar envelope com digest externo recalculado");
    {
        let conn = Connection::open(&db_path).expect("abrir SQLite para ataque de tag AEAD");
        conn.execute(
            "UPDATE omninode_chunks SET data = ?1 WHERE cid = ?2",
            params![&forged_wire, &cid_str],
        )
        .expect("gravar envelope com tag adulterada");
    }

    let err_aead_tag = reopened
        .open_encrypted_chunk(&plain_cid, &key)
        .expect_err("tag AEAD Poly1305 inválida deve ser rejeitada fail-closed");
    assert!(matches!(
        err_aead_tag,
        ChunkStorageError::EncryptedChunkRejected(_)
    ));

    // 6. Substituição direta no SQLite por texto claro também deve ser rejeitada na leitura.
    {
        let conn = Connection::open(&db_path).expect("abrir SQLite para injeção de plaintext");
        conn.execute(
            "UPDATE omninode_chunks SET data = ?1 WHERE cid = ?2",
            params![plaintext.as_slice(), &cid_str],
        )
        .expect("injetar plaintext no SQLite");
    }
    let err_injected_plain = reopened
        .get(&plain_cid)
        .expect_err("leitura de plaintext injetado em disco deve ser rejeitada");
    assert!(matches!(
        err_injected_plain,
        ChunkStorageError::EncryptedChunkRejected(_)
    ));

    drop(reopened);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn omninode_p4_codec_matches_deterministic_xchacha20_omninode_client_js_vector() {
    // Vetor determinístico compatível com `p2p/packages/omninode-client-js/src/p4-storage.ts`
    // (XChaCha20-Poly1305 + AAD `arkhe-p4-v1|xchacha20-poly1305|<plaintext_blake3>`).
    let codec = Arc::new(XChaCha20Poly1305ChunkCodec);
    let storage =
        ChunkStorage::in_memory_encrypted(codec.clone()).expect("ChunkStorage em memória P4");

    let key = [0x24u8; XCHACHA20_KEY_BYTES];
    let nonce = [0x7Bu8; XCHACHA20_NONCE_BYTES];
    let plaintext = b"vetor-paridade-omninode-client-js-p4";
    let cid = CidV1::from_bytes(plaintext);

    let (envelope, ciphertext) = codec
        .seal_chunk_with_nonce(&key, &nonce, plaintext)
        .expect("selagem determinística XChaCha20-Poly1305");
    assert_eq!(envelope.version, ENVELOPE_VERSION);
    assert_eq!(envelope.aead_alg, AEAD_ALG_XCHACHA20_POLY1305);
    assert_eq!(envelope.nonce, hex::encode(nonce));

    storage
        .put_encrypted(cid.clone(), &envelope, &ciphertext)
        .expect("persistir vetor determinístico no ChunkStorage");

    let (stored_env, stored_ct) = storage
        .get_encrypted(&cid)
        .expect("ler envelope validado")
        .expect("chunk deve existir");
    assert_eq!(stored_env, envelope);
    assert_eq!(stored_ct, ciphertext);

    let decrypted = storage
        .open_encrypted_chunk(&cid, &key)
        .expect("decifrar chunk determinístico")
        .expect("plaintext recuperado");
    assert_eq!(decrypted, plaintext);
}

#[tokio::test]
async fn filecoin_phase4b_adapter_fails_closed_when_flag_disabled() {
    let verifier = GatedFilecoinProofVerifier::from_config(
        &FilecoinPhase4bConfig::disabled(),
        EndpointPolicy::default(),
    )
    .expect("construção com Fase 4B desabilitada deve retornar verificador fail-closed");
    assert!(!verifier.is_enabled());

    let query = FilecoinDealQuery {
        deal_id: 42,
        expected_piece_cid: "baga6ea4seaqexamplepiececid000000000000000000000000000000000"
            .to_string(),
        expected_piece_size: Some(2048),
        expected_provider: None,
        current_epoch: Some(100),
        inclusion_proof: None,
    };

    let (envelope, _ct) =
        seal_encrypted_payload(&[0x11u8; 32], b"prova-filecoin-fase4b").expect("envelope válido");
    let err = verifier
        .verify_deal_proof(&envelope, &query)
        .await
        .expect_err("verificador Filecoin Fase 4B desabilitado deve falhar fechado com HOLD");
    assert!(
        matches!(
            err,
            P4StorageError::UnverifiedDealProof {
                verdict: DealVerdict::Hold,
                ..
            }
        ),
        "esperado UnverifiedDealProof(Hold), obtido: {err:?}"
    );
}

mod p4_daemon_storage_gate {
    use super::*;
    use arkhe_p2p_guard::PeerAllowlist;
    use libp2p_identity::Keypair;
    use omninode_service::server::{OmniNodeRequest, OmniNodeResponse, OmniNodeServer};
    use omninode_service::storage::build_daemon_chunk_storage;
    use omninode_service::Multiaddr;

    fn build_test_server(storage: ChunkStorage) -> OmniNodeServer {
        let identity = Keypair::generate_ed25519();
        let listen_addr: Multiaddr = "/ip4/127.0.0.1/tcp/0"
            .parse()
            .expect("multiaddr loopback válido");
        OmniNodeServer::new(
            storage,
            listen_addr,
            identity,
            Arc::new(PeerAllowlist::new(std::iter::empty())),
        )
    }

    /// Teste de consumidor negativo obrigatório (`I-07`, `I-08`, `P2P-AC15`, `P2P-AC16`):
    /// Exercita `build_daemon_chunk_storage` e `OmniNodeServer::handle_request` garantindo
    /// bloqueio fail-closed para texto claro, envelopes sem AEAD válido, ciphertext adulterado
    /// em trânsito ou corrompido em disco, e servidores sem codec P4 configurado.
    #[tokio::test]
    async fn neg_rejects_plaintext_and_tampered_chunk_via_server_rpc() {
        // 1. Bootstrap sem path e sem --allow-volatile-state deve falhar fechado.
        let err_missing_path = build_daemon_chunk_storage(None, false)
            .err()
            .expect("bootstrap sem path e sem modo volátil deve falhar fechado");
        assert!(
            matches!(err_missing_path, ChunkStorageError::Persistence(_)),
            "esperado erro Persistence no bootstrap fail-closed, obtido: {err_missing_path:?}"
        );

        // 2. Bootstrap em modo volátil explícito deve ativar codec P4 e rejeitar texto claro.
        let volatile_storage = build_daemon_chunk_storage(None, true)
            .expect("bootstrap volátil deve inicializar ChunkStorage em modo P4");
        assert!(
            volatile_storage.p4_codec().is_some(),
            "bootstrap volátil deve acoplar XChaCha20Poly1305ChunkCodec"
        );
        let plain_bytes = b"payload-texto-claro-proibido-p4-rpc";
        let plain_cid = CidV1::from_bytes(plain_bytes);
        let cid_str = plain_cid.to_string_repr();
        assert!(
            matches!(
                volatile_storage.put(plain_cid.clone(), plain_bytes.to_vec()),
                Err(ChunkStorageError::EncryptedChunkRejected(_))
            ),
            "storage volátil do daemon deve rejeitar texto claro"
        );

        // 3. Bootstrap durável SQLite WAL via build_daemon_chunk_storage + OmniNodeServer.
        let (dir, db_path) = unique_temp_db("daemon-rpc-neg");
        let storage = build_daemon_chunk_storage(Some(&db_path), false)
            .expect("bootstrap durável SQLite WAL em modo P4");
        assert!(
            storage.p4_codec().is_some(),
            "bootstrap durável deve acoplar XChaCha20Poly1305ChunkCodec"
        );
        let server = build_test_server(storage);

        let codec = XChaCha20Poly1305ChunkCodec;
        let key = [0x5Au8; XCHACHA20_KEY_BYTES];
        let (valid_env, valid_ct) = codec
            .seal_chunk_with_nonce(&key, &[0x42u8; XCHACHA20_NONCE_BYTES], plain_bytes)
            .expect("selagem P4 válida");

        // 3a. PutEncryptedChunk com envelope forjado (aead_alg = "none" + plaintext) -> Error.
        let forged_plain_env = EncryptedStorageEnvelope {
            version: ENVELOPE_VERSION,
            aead_alg: "none".to_string(),
            nonce: hex::encode([0x42u8; XCHACHA20_NONCE_BYTES]),
            ciphertext_blake3: valid_env.plaintext_blake3.clone(),
            plaintext_blake3: valid_env.plaintext_blake3.clone(),
            cid: String::new(),
            pin_status: PinStatus::Unpinned,
            filecoin_deal_proof: None,
        };
        let resp_plain = server
            .handle_request(OmniNodeRequest::PutEncryptedChunk {
                cid: cid_str.clone(),
                envelope: forged_plain_env,
                ciphertext: plain_bytes.to_vec(),
            })
            .await;
        assert!(
            matches!(resp_plain, OmniNodeResponse::Error { ref message } if message.contains("FAIL_CLOSED")),
            "PutEncryptedChunk deve rejeitar envelope sem AEAD/texto claro, obtido: {resp_plain:?}"
        );

        // 3b. PutEncryptedChunk com ciphertext adulterado (divergência de digest BLAKE3) -> Error.
        let mut tampered_ct = valid_ct.clone();
        tampered_ct[0] ^= 0xFF;
        let resp_tampered_put = server
            .handle_request(OmniNodeRequest::PutEncryptedChunk {
                cid: cid_str.clone(),
                envelope: valid_env.clone(),
                ciphertext: tampered_ct,
            })
            .await;
        assert!(
            matches!(resp_tampered_put, OmniNodeResponse::Error { ref message } if message.contains("FAIL_CLOSED")),
            "PutEncryptedChunk deve rejeitar ciphertext adulterado, obtido: {resp_tampered_put:?}"
        );

        // 3c. Nada foi persistido após rejeições: GetEncryptedChunk deve falhar fechado.
        let resp_missing = server
            .handle_request(OmniNodeRequest::GetEncryptedChunk {
                cid: cid_str.clone(),
            })
            .await;
        assert!(
            matches!(resp_missing, OmniNodeResponse::Error { .. }),
            "GetEncryptedChunk para CID inexistente deve retornar Error, obtido: {resp_missing:?}"
        );

        // 3d. Persiste chunk válido via RPC e corrompe 1 bit diretamente no SQLite WAL ->
        //     GetEncryptedChunk deve rejeitar fail-closed.
        let resp_stored = server
            .handle_request(OmniNodeRequest::PutEncryptedChunk {
                cid: cid_str.clone(),
                envelope: valid_env.clone(),
                ciphertext: valid_ct.clone(),
            })
            .await;
        assert!(
            matches!(
                resp_stored,
                OmniNodeResponse::EncryptedChunkStored {
                    ref cid,
                    ref ciphertext_blake3,
                } if cid == &cid_str && ciphertext_blake3 == &valid_env.ciphertext_blake3
            ),
            "PutEncryptedChunk válido deve persistir antes da corrupção, obtido: {resp_stored:?}"
        );

        {
            let conn = Connection::open(&db_path).expect("abrir SQLite para corromper blob");
            let mut blob: Vec<u8> = conn
                .query_row(
                    "SELECT data FROM omninode_chunks WHERE cid = ?1",
                    params![&cid_str],
                    |row| row.get(0),
                )
                .expect("ler blob armazenado");
            let last = blob.len() - 1;
            blob[last] ^= 0x01;
            conn.execute(
                "UPDATE omninode_chunks SET data = ?1 WHERE cid = ?2",
                params![&blob, &cid_str],
            )
            .expect("gravar blob corrompido no SQLite");
        }

        let resp_corrupted_get = server
            .handle_request(OmniNodeRequest::GetEncryptedChunk {
                cid: cid_str.clone(),
            })
            .await;
        assert!(
            matches!(resp_corrupted_get, OmniNodeResponse::Error { ref message } if message.contains("FAIL_CLOSED")),
            "GetEncryptedChunk deve rejeitar blob corrompido em disco, obtido: {resp_corrupted_get:?}"
        );

        // 3e. Injeção direta de plaintext no SQLite também deve ser rejeitada via GetEncryptedChunk.
        {
            let conn = Connection::open(&db_path).expect("abrir SQLite para injeção de plaintext");
            conn.execute(
                "UPDATE omninode_chunks SET data = ?1 WHERE cid = ?2",
                params![plain_bytes.as_slice(), &cid_str],
            )
            .expect("injetar plaintext no SQLite");
        }
        let resp_injected_plain = server
            .handle_request(OmniNodeRequest::GetEncryptedChunk {
                cid: cid_str.clone(),
            })
            .await;
        assert!(
            matches!(resp_injected_plain, OmniNodeResponse::Error { ref message } if message.contains("FAIL_CLOSED")),
            "GetEncryptedChunk deve rejeitar plaintext injetado no SQLite, obtido: {resp_injected_plain:?}"
        );

        // 4. Servidor mal configurado sem codec P4 (ChunkStorage::new()) deve falhar fechado nas rotas P4.
        let unencrypted_server = build_test_server(ChunkStorage::new());
        let resp_no_codec = unencrypted_server
            .handle_request(OmniNodeRequest::PutEncryptedChunk {
                cid: cid_str,
                envelope: valid_env,
                ciphertext: valid_ct,
            })
            .await;
        assert!(
            matches!(resp_no_codec, OmniNodeResponse::Error { ref message } if message.contains("FAIL_CLOSED")),
            "OmniNodeServer sem codec P4 deve rejeitar PutEncryptedChunk fail-closed, obtido: {resp_no_codec:?}"
        );

        drop(server);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Teste de consumidor positivo obrigatório (`I-07`, `I-08`, `P2P-AC15`, `P2P-AC16`):
    /// Valida roundtrip completo `PutEncryptedChunk` -> reinício do SQLite WAL via
    /// `build_daemon_chunk_storage` -> `GetEncryptedChunk` -> decifragem AEAD `XChaCha20-Poly1305`.
    #[tokio::test]
    async fn pos_roundtrip_encrypted_chunk_over_omninode_server() {
        let (dir, db_path) = unique_temp_db("daemon-rpc-pos");
        let codec = XChaCha20Poly1305ChunkCodec;
        let key = [0xA5u8; XCHACHA20_KEY_BYTES];
        let plaintext = b"chunk-cifrado-p4-roundtrip-omninode-server-rpc";
        let cid = CidV1::from_bytes(plaintext);
        let cid_str = cid.to_string_repr();

        let (envelope, ciphertext) = codec
            .seal_chunk(&key, plaintext)
            .expect("selagem XChaCha20-Poly1305 válida");
        assert_eq!(envelope.aead_alg, AEAD_ALG_XCHACHA20_POLY1305);

        {
            let storage = build_daemon_chunk_storage(Some(&db_path), false)
                .expect("abrir armazenamento durável P4 via build_daemon_chunk_storage");
            let server = build_test_server(storage);

            let put_resp = server
                .handle_request(OmniNodeRequest::PutEncryptedChunk {
                    cid: cid_str.clone(),
                    envelope: envelope.clone(),
                    ciphertext: ciphertext.clone(),
                })
                .await;
            assert!(
                matches!(
                    put_resp,
                    OmniNodeResponse::EncryptedChunkStored {
                        cid: ref stored_cid,
                        ref ciphertext_blake3,
                    } if stored_cid == &cid_str && ciphertext_blake3 == &envelope.ciphertext_blake3
                ),
                "PutEncryptedChunk válido deve retornar EncryptedChunkStored, obtido: {put_resp:?}"
            );
        }

        // Reabre o banco SQLite WAL via helper de bootstrap do daemon e lê pelo OmniNodeServer::handle_request.
        let reopened_storage = build_daemon_chunk_storage(Some(&db_path), false)
            .expect("reabrir armazenamento durável P4 após reinício");
        let reopened_server = build_test_server(reopened_storage);

        let get_resp = reopened_server
            .handle_request(OmniNodeRequest::GetEncryptedChunk {
                cid: cid_str.clone(),
            })
            .await;
        match get_resp {
            OmniNodeResponse::EncryptedChunk {
                cid: fetched_cid,
                envelope: fetched_env,
                ciphertext: fetched_ct,
            } => {
                assert_eq!(fetched_cid, cid_str);
                assert_eq!(fetched_env, envelope);
                assert_eq!(fetched_ct, ciphertext);
                let decrypted = codec
                    .open_chunk(&key, &fetched_env, &fetched_ct)
                    .expect("decifragem AEAD XChaCha20-Poly1305 deve suceder");
                assert_eq!(decrypted, plaintext);
            }
            other => panic!(
                "esperado OmniNodeResponse::EncryptedChunk após reinício WAL, obtido: {other:?}"
            ),
        }

        drop(reopened_server);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

fn reserve_loopback_addr() -> std::net::SocketAddr {
    let listener =
        std::net::TcpListener::bind("127.0.0.1:0").expect("reservar porta loopback efêmera");
    listener.local_addr().expect("endereço loopback local")
}

async fn http_get_json(
    addr: std::net::SocketAddr,
    path: &str,
) -> std::io::Result<(u16, serde_json::Value)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await?;
    let (head, body) = raw.split_once("\r\n\r\n").ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "resposta HTTP incompleta")
    })?;
    let status: u16 = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "status HTTP inválido")
        })?;
    let json = serde_json::from_str(body.trim())
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    Ok((status, json))
}

async fn wait_for_readyz(addr: std::net::SocketAddr, timeout: std::time::Duration) {
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        if let Ok((200, _)) = http_get_json(addr, "/readyz").await {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("omninode não ficou pronto em /readyz dentro de {timeout:?}");
}

fn terminate_child(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if let Ok(Some(_)) = child.try_wait() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Teste de consumidor negativo obrigatório:
/// Valida que o modo padrão (`P4StorageMode::default() == StrictAead`) rejeita texto claro
/// sem `--allow-unencrypted-chunks`, e que os handlers RPC `PutEncryptedChunk`/`GetEncryptedChunk`
/// em `OmniNodeServer` aceitam apenas envelopes AEAD P4 válidos.
#[tokio::test]
async fn neg_default_bootstrap_rejects_plaintext_without_opt_out() {
    use omninode_service::server::{OmniNodeRequest, OmniNodeResponse, OmniNodeServer};
    use omninode_service::storage::P4StorageMode;

    assert_eq!(P4StorageMode::default(), P4StorageMode::StrictAead);
    assert!(P4StorageMode::default().is_strict_aead());

    let (dir, db_path) = unique_temp_db("default-bootstrap-strict");
    let plaintext = b"chunk-em-claro-bloqueado-no-bootstrap-padrao-p4";
    let plain_cid = CidV1::from_bytes(plaintext);

    // 1. Bootstrap padrão (SQLite WAL e volátil) rejeita texto claro sem opt-out explícito.
    let default_wal = ChunkStorage::open_with_mode(&db_path, P4StorageMode::default())
        .expect("abrir SQLite WAL com P4StorageMode::default()");
    assert!(default_wal.is_p4_strict_aead());
    let err_wal = default_wal
        .put(plain_cid.clone(), plaintext.to_vec())
        .expect_err("bootstrap SQLite padrão deve rejeitar plaintext sem opt-out");
    assert!(matches!(
        err_wal,
        ChunkStorageError::EncryptedChunkRejected(_)
    ));

    let default_mem = ChunkStorage::in_memory_with_mode(P4StorageMode::default())
        .expect("abrir SQLite em memória com P4StorageMode::default()");
    assert!(default_mem.is_p4_strict_aead());
    let err_mem = default_mem
        .put(plain_cid.clone(), plaintext.to_vec())
        .expect_err("bootstrap volátil padrão deve rejeitar plaintext sem opt-out");
    assert!(matches!(
        err_mem,
        ChunkStorageError::EncryptedChunkRejected(_)
    ));

    // 2. RPC `PutEncryptedChunk` / `GetEncryptedChunk` no OmniNodeServer com storage P4 padrão:
    //    rejeita envelope sem AEAD válido e persiste/recupera chunks selados com XChaCha20-Poly1305.
    let server = OmniNodeServer::new(
        default_wal,
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        libp2p_identity::Keypair::generate_ed25519(),
        Arc::new(arkhe_p2p_guard::DenyAllAdmissionPolicy),
    );

    let key = [0x5Au8; XCHACHA20_KEY_BYTES];
    let (valid_env, valid_ct) =
        seal_encrypted_payload(&key, plaintext).expect("selar payload P4 válido");

    // Envelope forjado em texto claro deve ser rejeitado fail-closed pelo RPC.
    let forged_env = EncryptedStorageEnvelope {
        version: ENVELOPE_VERSION,
        aead_alg: "none".to_string(),
        nonce: valid_env.nonce.clone(),
        ciphertext_blake3: valid_env.plaintext_blake3.clone(),
        plaintext_blake3: valid_env.plaintext_blake3.clone(),
        cid: String::new(),
        pin_status: PinStatus::Unpinned,
        filecoin_deal_proof: None,
    };
    let forged_resp = server
        .handle_request(OmniNodeRequest::PutEncryptedChunk {
            cid: plain_cid.to_string_repr(),
            envelope: forged_env,
            ciphertext: plaintext.to_vec(),
        })
        .await;
    assert!(
        matches!(forged_resp, OmniNodeResponse::Error { .. }),
        "PutEncryptedChunk deve rejeitar envelope sem AEAD válido, obtido: {forged_resp:?}"
    );

    // Chunk P4 válido deve persistir e ser recuperado via GetEncryptedChunk.
    let put_resp = server
        .handle_request(OmniNodeRequest::PutEncryptedChunk {
            cid: plain_cid.to_string_repr(),
            envelope: valid_env.clone(),
            ciphertext: valid_ct.clone(),
        })
        .await;
    match put_resp {
        OmniNodeResponse::EncryptedChunkStored {
            cid,
            ciphertext_blake3,
        } => {
            assert_eq!(cid, plain_cid.to_string_repr());
            assert_eq!(ciphertext_blake3, valid_env.ciphertext_blake3);
        }
        other => panic!("esperado EncryptedChunkStored, obtido: {other:?}"),
    }

    let get_resp = server
        .handle_request(OmniNodeRequest::GetEncryptedChunk {
            cid: plain_cid.to_string_repr(),
        })
        .await;
    match get_resp {
        OmniNodeResponse::EncryptedChunk {
            cid,
            envelope,
            ciphertext,
        } => {
            assert_eq!(cid, plain_cid.to_string_repr());
            assert_eq!(envelope, valid_env);
            assert_eq!(ciphertext, valid_ct);
            let decrypted = XChaCha20Poly1305ChunkCodec
                .open_chunk(&key, &envelope, &ciphertext)
                .expect("decifrar chunk retornado via GetEncryptedChunk");
            assert_eq!(decrypted, plaintext);
        }
        other => panic!("esperado EncryptedChunk, obtido: {other:?}"),
    }

    // 3. Opt-out explícito (`LegacyUnencryptedOptOut`) permite migração de banco legado.
    let (legacy_dir, legacy_db) = unique_temp_db("legacy-opt-out");
    let legacy_storage =
        ChunkStorage::open_with_mode(&legacy_db, P4StorageMode::LegacyUnencryptedOptOut)
            .expect("abrir SQLite WAL com opt-out legado");
    assert!(!legacy_storage.is_p4_strict_aead());
    legacy_storage
        .put(plain_cid.clone(), plaintext.to_vec())
        .expect("opt-out legado explícito deve permitir janela de migração");
    assert_eq!(
        legacy_storage.get(&plain_cid).expect("ler chunk legado"),
        Some(plaintext.to_vec())
    );

    drop(server);
    drop(legacy_storage);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&legacy_dir);
}

/// Teste de consumidor positivo obrigatório:
/// Valida que o binário real `omninode-service` sinaliza `p4_strict_aead: true` em `/healthz`
/// no bootstrap padrão e `p4_strict_aead: false` somente com a flag explícita auditável
/// `--allow-unencrypted-chunks`.
#[tokio::test]
async fn pos_healthz_reports_p4_encryption_enforcement() {
    use std::process::{Command, Stdio};

    let bin = env!("CARGO_BIN_EXE_omninode-service");

    // 1. Bootstrap padrão (sem --allow-unencrypted-chunks): /healthz reporta p4_strict_aead = true.
    let strict_health_addr = reserve_loopback_addr();
    let (strict_dir, _) = unique_temp_db("healthz-strict");
    std::fs::create_dir_all(&strict_dir).expect("criar diretório temporário strict");
    let mut strict_child = Command::new(bin)
        .args([
            "--allow-volatile-state",
            "--allow-insecure-no-kya-handshake",
        ])
        .env("OMNINODE_PORT", "0")
        .env(
            "OMNINODE_IDENTITY_KEY_PATH",
            strict_dir.join("omninode-identity.key"),
        )
        .env("OMNINODE_HEALTH_ADDR", strict_health_addr.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("iniciar omninode-service em modo P4 estrito padrão");

    wait_for_readyz(strict_health_addr, std::time::Duration::from_secs(10)).await;
    let (status, body) = http_get_json(strict_health_addr, "/healthz")
        .await
        .expect("consultar /healthz em modo padrão");
    assert_eq!(status, 200);
    assert_eq!(body["alive"], true);
    assert_eq!(body["service"], "omninode");
    assert_eq!(
        body["p4_strict_aead"], true,
        "/healthz padrão deve sinalizar p4_strict_aead=true, obtido: {body}"
    );
    terminate_child(&mut strict_child);

    // 2. Opt-out explícito (--allow-unencrypted-chunks): /healthz reporta p4_strict_aead = false.
    let optout_health_addr = reserve_loopback_addr();
    let (optout_dir, _) = unique_temp_db("healthz-optout");
    std::fs::create_dir_all(&optout_dir).expect("criar diretório temporário optout");
    let mut optout_child = Command::new(bin)
        .args([
            "--allow-volatile-state",
            "--allow-unencrypted-chunks",
            "--allow-insecure-no-kya-handshake",
        ])
        .env("OMNINODE_PORT", "0")
        .env(
            "OMNINODE_IDENTITY_KEY_PATH",
            optout_dir.join("omninode-identity.key"),
        )
        .env("OMNINODE_HEALTH_ADDR", optout_health_addr.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("iniciar omninode-service com --allow-unencrypted-chunks");

    wait_for_readyz(optout_health_addr, std::time::Duration::from_secs(10)).await;
    let (status, body) = http_get_json(optout_health_addr, "/healthz")
        .await
        .expect("consultar /healthz com --allow-unencrypted-chunks");
    assert_eq!(status, 200);
    assert_eq!(body["alive"], true);
    assert_eq!(body["service"], "omninode");
    assert_eq!(
        body["p4_strict_aead"], false,
        "/healthz com --allow-unencrypted-chunks deve sinalizar p4_strict_aead=false, obtido: {body}"
    );
    terminate_child(&mut optout_child);

    let _ = std::fs::remove_dir_all(&strict_dir);
    let _ = std::fs::remove_dir_all(&optout_dir);
}

struct LoopbackKuboState {
    blobs: std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>,
    pinned: std::sync::Mutex<Vec<String>>,
    tamper_cat_bit: std::sync::atomic::AtomicBool,
}

async fn read_loopback_http_request(
    socket: &mut tokio::net::TcpStream,
) -> Option<(String, String, Vec<u8>)> {
    use tokio::io::AsyncReadExt;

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

fn extract_loopback_multipart_file(body: &[u8]) -> Option<Vec<u8>> {
    let header_sep = body.windows(4).position(|w| w == b"\r\n\r\n")?;
    let rest = &body[header_sep + 4..];
    let tail_pos = rest.windows(4).rposition(|w| w == b"\r\n--")?;
    Some(rest[..tail_pos].to_vec())
}

fn loopback_query_arg(path: &str, key: &str) -> Option<String> {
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

async fn write_loopback_http_response(
    socket: &mut tokio::net::TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) {
    use tokio::io::AsyncWriteExt;

    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = socket.write_all(header.as_bytes()).await;
    let _ = socket.write_all(body).await;
    let _ = socket.shutdown().await;
}

async fn spawn_loopback_kubo_server() -> (String, Arc<LoopbackKuboState>) {
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicBool, Ordering};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("vincular servidor Kubo loopback");
    let addr = listener.local_addr().expect("endereço loopback Kubo");
    let state = Arc::new(LoopbackKuboState {
        blobs: std::sync::Mutex::new(std::collections::HashMap::new()),
        pinned: std::sync::Mutex::new(Vec::new()),
        tamper_cat_bit: AtomicBool::new(false),
    });

    let server_state = Arc::clone(&state);
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&server_state);
            tokio::spawn(async move {
                let Some((_method, path, body)) = read_loopback_http_request(&mut socket).await
                else {
                    return;
                };
                if path.starts_with("/api/v0/add") {
                    let Some(file_bytes) = extract_loopback_multipart_file(&body) else {
                        write_loopback_http_response(
                            &mut socket,
                            "400 Bad Request",
                            "text/plain",
                            b"bad",
                        )
                        .await;
                        return;
                    };
                    let digest_hex = hex::encode(Sha256::digest(&file_bytes));
                    let cid = format!("bafkrei{}", &digest_hex[..32]);
                    let size = file_bytes.len();
                    st.blobs.lock().unwrap().insert(cid.clone(), file_bytes);
                    let json = format!(r#"{{"Hash":"{cid}","Size":"{size}"}}"#);
                    write_loopback_http_response(
                        &mut socket,
                        "200 OK",
                        "application/json",
                        json.as_bytes(),
                    )
                    .await;
                } else if path.starts_with("/api/v0/pin/add") {
                    let Some(cid) = loopback_query_arg(&path, "arg") else {
                        write_loopback_http_response(
                            &mut socket,
                            "400 Bad Request",
                            "text/plain",
                            b"arg",
                        )
                        .await;
                        return;
                    };
                    st.pinned.lock().unwrap().push(cid.clone());
                    let json = format!(r#"{{"Pins":["{cid}"]}}"#);
                    write_loopback_http_response(
                        &mut socket,
                        "200 OK",
                        "application/json",
                        json.as_bytes(),
                    )
                    .await;
                } else if path.starts_with("/api/v0/cat") {
                    let Some(cid) = loopback_query_arg(&path, "arg") else {
                        write_loopback_http_response(
                            &mut socket,
                            "400 Bad Request",
                            "text/plain",
                            b"arg",
                        )
                        .await;
                        return;
                    };
                    let maybe = st.blobs.lock().unwrap().get(&cid).cloned();
                    match maybe {
                        Some(mut bytes) => {
                            if st.tamper_cat_bit.load(Ordering::SeqCst) && !bytes.is_empty() {
                                bytes[0] ^= 0x01;
                            }
                            write_loopback_http_response(
                                &mut socket,
                                "200 OK",
                                "application/octet-stream",
                                &bytes,
                            )
                            .await;
                        }
                        None => {
                            write_loopback_http_response(
                                &mut socket,
                                "404 Not Found",
                                "text/plain",
                                b"missing",
                            )
                            .await;
                        }
                    }
                } else {
                    write_loopback_http_response(
                        &mut socket,
                        "404 Not Found",
                        "text/plain",
                        b"unknown",
                    )
                    .await;
                }
            });
        }
    });

    (format!("http://127.0.0.1:{}", addr.port()), state)
}

/// Teste de consumidor obrigatório (`KuboIpfsClient` + verificação SHA-256 + `DealVerdict::Hold`):
/// Se o acoplamento de `KuboIpfsClient` (pinning, verificação de digest SHA-256/BLAKE3-256 em
/// `fetch_verified_ciphertext` ou `DealVerdict::Hold` explícito para consultas Filecoin) for
/// removido do `ChunkStorage` do `omninode`, este teste falha imediatamente.
#[tokio::test]
#[allow(deprecated)]
async fn omninode_kubo_pin_and_digest_verification_rejects_corrupted_ciphertext() {
    use omninode_service::storage::{IpfsPinningConfig, P4StorageMode};
    use sha2::{Digest, Sha256};
    use std::sync::atomic::Ordering;

    let (kubo_url, kubo_state) = spawn_loopback_kubo_server().await;
    let (dir, db_path) = unique_temp_db("kubo-pin-digest");

    let key = [0x4Du8; XCHACHA20_KEY_BYTES];
    let plaintext = b"payload-confidencial-p4-kubo-pinning-sha256-omninode";
    let codec = XChaCha20Poly1305ChunkCodec;
    let (envelope, ciphertext) = codec
        .seal_chunk(&key, plaintext)
        .expect("selagem XChaCha20-Poly1305 válida");
    let expected_sha256: [u8; 32] = Sha256::digest(&ciphertext).into();

    // 1. Sem Kubo acoplado, operações de pinning/leitura IPFS falham fechadas.
    let unconfigured = ChunkStorage::open_with_mode(&db_path, P4StorageMode::StrictAead)
        .expect("abrir ChunkStorage P4 sem Kubo");
    assert!(!unconfigured.has_ipfs_pinning());
    assert!(matches!(
        unconfigured
            .pin_encrypted_chunk(&envelope, &ciphertext)
            .await,
        Err(ChunkStorageError::IpfsPinning(_))
    ));
    assert!(matches!(
        unconfigured
            .fetch_verified_ciphertext(&envelope, &expected_sha256)
            .await,
        Err(ChunkStorageError::IpfsPinning(_))
    ));

    // 2. Endpoint HTTP em claro sem allow_cleartext_loopback é rejeitado fail-closed.
    let strict_cfg = IpfsPinningConfig::new(&kubo_url);
    assert!(matches!(
        unconfigured.clone().with_ipfs_pinning(&strict_cfg),
        Err(ChunkStorageError::IpfsPinning(_))
    ));

    // 3. Acoplamento Kubo válido em loopback: pinning + digest SHA-256 + leitura verificada.
    let loopback_cfg = IpfsPinningConfig::new(&kubo_url).with_allow_cleartext_loopback(true);
    let storage = unconfigured
        .with_ipfs_pinning(&loopback_cfg)
        .expect("acoplar KuboIpfsClient loopback ao ChunkStorage");
    assert!(storage.has_ipfs_pinning());

    let pin_result = storage
        .pin_encrypted_chunk(&envelope, &ciphertext)
        .await
        .expect("pin_encrypted_chunk deve enviar e fixar ciphertext no Kubo loopback");
    assert_eq!(pin_result.receipt.pin_status, PinStatus::Pinned);
    assert!(!pin_result.receipt.cid.is_empty());
    assert_eq!(pin_result.ciphertext_sha256, expected_sha256);
    assert!(
        kubo_state
            .pinned
            .lock()
            .unwrap()
            .contains(&pin_result.receipt.cid),
        "servidor Kubo loopback deve registrar /api/v0/pin/add para o CID retornado"
    );

    let mut pinned_envelope = envelope.clone();
    pinned_envelope.cid = pin_result.receipt.cid.clone();
    pinned_envelope.pin_status = pin_result.receipt.pin_status.clone();

    let fetched = storage
        .fetch_verified_ciphertext(&pinned_envelope, &pin_result.ciphertext_sha256)
        .await
        .expect("fetch_verified_ciphertext válido deve suceder");
    assert_eq!(fetched, ciphertext);
    let decrypted = codec
        .open_chunk(&key, &pinned_envelope, &fetched)
        .expect("ciphertext baixado do Kubo deve decifrar para o plaintext original");
    assert_eq!(decrypted, plaintext);

    // 4. Corrupção de 1 bit no ciphertext retornado pelo Kubo (/api/v0/cat) deve ser rejeitada.
    kubo_state.tamper_cat_bit.store(true, Ordering::SeqCst);
    let err_corrupted = storage
        .fetch_verified_ciphertext(&pinned_envelope, &pin_result.ciphertext_sha256)
        .await
        .expect_err("fetch_verified_ciphertext deve rejeitar ciphertext corrompido pelo Kubo");
    assert!(
        matches!(err_corrupted, ChunkStorageError::EncryptedChunkRejected(_)),
        "esperado EncryptedChunkRejected para ciphertext corrompido, obtido: {err_corrupted:?}"
    );

    // 5. Divergência no digest SHA-256 esperado deve ser rejeitada fail-closed mesmo com BLAKE3 íntegro.
    kubo_state.tamper_cat_bit.store(false, Ordering::SeqCst);
    let mut wrong_sha256 = pin_result.ciphertext_sha256;
    wrong_sha256[0] ^= 0xFF;
    let err_sha256 = storage
        .fetch_verified_ciphertext(&pinned_envelope, &wrong_sha256)
        .await
        .expect_err("fetch_verified_ciphertext deve rejeitar divergência de digest SHA-256");
    assert!(
        matches!(err_sha256, ChunkStorageError::IpfsDigestMismatch { .. }),
        "esperado IpfsDigestMismatch para digest SHA-256 divergente, obtido: {err_sha256:?}"
    );

    // 6. Consultas Filecoin retornam DealVerdict::Hold explícito até a fase 2.
    let filecoin_query = FilecoinDealQuery {
        deal_id: 77,
        expected_piece_cid: "baga6ea4seaqexamplepiececid000000000000000000000000000000000"
            .to_string(),
        expected_piece_size: Some(2048),
        expected_provider: None,
        current_epoch: Some(200),
        inclusion_proof: None,
    };
    assert_eq!(
        storage.query_filecoin_deal_verdict(&pinned_envelope, &filecoin_query),
        DealVerdict::Hold,
        "consultas Filecoin devem retornar DealVerdict::Hold explícito até a fase 2"
    );

    // 7. Wiring em main.rs bloqueia fail-closed quando OMNINODE_IPFS_API_URL usa HTTP em claro
    //    sem OMNINODE_IPFS_ALLOW_CLEARTEXT_LOOPBACK=true.
    let bin = env!("CARGO_BIN_EXE_omninode-service");
    let output = std::process::Command::new(bin)
        .arg("--allow-volatile-state")
        .env("OMNINODE_IPFS_API_URL", &kubo_url)
        .env_remove("OMNINODE_IPFS_ALLOW_CLEARTEXT_LOOPBACK")
        .output()
        .expect("executar omninode-service com OMNINODE_IPFS_API_URL em claro");
    assert!(
        !output.status.success(),
        "omninode-service deve falhar fechado quando OMNINODE_IPFS_API_URL em claro não autoriza loopback"
    );

    drop(storage);
    let _ = std::fs::remove_dir_all(&dir);
}

mod p4_kubo_lotus_helpers {
    use arkhe_p2p::p4_storage::{hash_merkle_pair, MerkleInclusionProof, MerkleSide, MerkleStep};
    use std::collections::HashMap;
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    pub const SAMPLE_PIECE_CID: &str =
        "baga6ea4seaqao7s73y24kcutaosvacpdjgfe5pw76ooefnyqw4ynr3d2y6x2mpq";

    pub struct LoopbackKuboState {
        pub blobs: Mutex<HashMap<String, Vec<u8>>>,
        pub pinned: Mutex<Vec<String>>,
        pub tamper_cat_bit: AtomicBool,
        pub requests_received: AtomicUsize,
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

    pub async fn spawn_loopback_kubo_server() -> (String, Arc<LoopbackKuboState>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback Kubo test server");
        let addr = listener.local_addr().expect("local addr Kubo");
        let state = Arc::new(LoopbackKuboState {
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
                            write_http_response(
                                &mut socket,
                                "400 Bad Request",
                                "text/plain",
                                b"bad",
                            )
                            .await;
                            return;
                        };
                        use sha2::Digest as _;
                        let digest = hex::encode(sha2::Sha256::digest(&file_bytes));
                        let cid = format!("bafkrei{}", &digest[..32]);
                        let size = file_bytes.len();
                        st.blobs.lock().unwrap().insert(cid.clone(), file_bytes);
                        let json = format!(r#"{{"Hash":"{cid}","Size":"{size}"}}"#);
                        write_http_response(
                            &mut socket,
                            "200 OK",
                            "application/json",
                            json.as_bytes(),
                        )
                        .await;
                    } else if path.starts_with("/api/v0/pin/add") {
                        let Some(cid) = query_arg(&path, "arg") else {
                            write_http_response(
                                &mut socket,
                                "400 Bad Request",
                                "text/plain",
                                b"arg",
                            )
                            .await;
                            return;
                        };
                        st.pinned.lock().unwrap().push(cid.clone());
                        let json = format!(r#"{{"Pins":["{cid}"]}}"#);
                        write_http_response(
                            &mut socket,
                            "200 OK",
                            "application/json",
                            json.as_bytes(),
                        )
                        .await;
                    } else if path.starts_with("/api/v0/cat") {
                        let Some(cid) = query_arg(&path, "arg") else {
                            write_http_response(
                                &mut socket,
                                "400 Bad Request",
                                "text/plain",
                                b"arg",
                            )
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

    pub async fn spawn_loopback_lotus_rpc(response_json: Arc<Mutex<String>>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback Lotus JSON-RPC test server");
        let addr = listener.local_addr().expect("local addr Lotus");

        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let payload = Arc::clone(&response_json);
                tokio::spawn(async move {
                    let Some((_method, _path, _req_body)) = read_http_request(&mut socket).await
                    else {
                        return;
                    };
                    let body = payload.lock().unwrap().clone();
                    write_http_response(&mut socket, "200 OK", "application/json", body.as_bytes())
                        .await;
                });
            }
        });

        format!("http://127.0.0.1:{}/rpc/v0", addr.port())
    }

    pub fn build_valid_merkle_proof(leaf_blake3: &str) -> MerkleInclusionProof {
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
}

/// Teste de consumidor obrigatório (Guardrail Mecânico #1):
/// Valida o acoplamento real de `KuboIpfsClient` e `LotusFilecoinProofVerifier` (via
/// `P4EncryptedStorageClient` de `integration/arkhe-p2p`) ao `omninode`:
/// 1. `PutEncryptedChunk` fixa ciphertext cifrado em servidor HTTP Kubo local e `GetEncryptedChunk`
///    recupera + valida digest `BLAKE3-256` diretamente do Kubo (falhando fechado em adulteração);
/// 2. Verificação de deals Filecoin rejeita *fail-closed* com `DealVerdict::Hold` quando a prova
///    está ausente ou Lotus não está configurado, rejeita deal punido (*slashed*, `SlashEpoch >= 0`),
///    e aceita deal ativo selado com prova de inclusão Merkle válida (`DealVerdict::Verified`);
/// 3. `/healthz` reporta honestamente o backend P4 ativo tanto em modo local quanto com Kubo/Lotus
///    via variáveis `OMNINODE_IPFS_API_URL` e `OMNINODE_LOTUS_RPC_URL`.
#[tokio::test]
async fn omninode_pins_encrypted_chunk_to_kubo_and_verifies_lotus_deal_fail_closed() {
    use omninode_service::health::{
        spawn_loopback_health_server_for_monitor, OmniNodeHealthMonitor,
    };
    use omninode_service::p4_distributed::KuboLotusP4Backend;
    use omninode_service::server::{OmniNodeRequest, OmniNodeResponse, OmniNodeServer};
    use omninode_service::storage::{P4DistributedConfig, P4StorageMode};
    use std::process::{Command, Stdio};
    use std::sync::{atomic::Ordering, Mutex};

    let (kubo_url, kubo_state) = p4_kubo_lotus_helpers::spawn_loopback_kubo_server().await;

    let active_deal_json = format!(
        r#"{{
            "jsonrpc": "2.0",
            "id": 1,
            "result": {{
                "Proposal": {{
                    "PieceCID": {{ "/": "{}" }},
                    "PieceSize": 4096,
                    "VerifiedDeal": true,
                    "Client": "f1arkheclient001",
                    "Provider": "f01234",
                    "EndEpoch": 500000
                }},
                "State": {{
                    "SectorStartEpoch": 1200,
                    "SlashEpoch": -1
                }}
            }}
        }}"#,
        p4_kubo_lotus_helpers::SAMPLE_PIECE_CID
    );
    let slashed_deal_json = format!(
        r#"{{
            "jsonrpc": "2.0",
            "id": 1,
            "result": {{
                "Proposal": {{
                    "PieceCID": {{ "/": "{}" }},
                    "PieceSize": 4096,
                    "VerifiedDeal": true,
                    "Client": "f1arkheclient001",
                    "Provider": "f01234",
                    "EndEpoch": 500000
                }},
                "State": {{
                    "SectorStartEpoch": 1200,
                    "SlashEpoch": 2500
                }}
            }}
        }}"#,
        p4_kubo_lotus_helpers::SAMPLE_PIECE_CID
    );
    let unsealed_deal_json = format!(
        r#"{{
            "jsonrpc": "2.0",
            "id": 1,
            "result": {{
                "Proposal": {{
                    "PieceCID": {{ "/": "{}" }},
                    "PieceSize": 4096,
                    "VerifiedDeal": false,
                    "Client": "f1arkheclient001",
                    "Provider": "f01234",
                    "EndEpoch": 500000
                }},
                "State": {{
                    "SectorStartEpoch": -1,
                    "SlashEpoch": -1
                }}
            }}
        }}"#,
        p4_kubo_lotus_helpers::SAMPLE_PIECE_CID
    );

    let lotus_response = Arc::new(Mutex::new(active_deal_json.clone()));
    let lotus_url =
        p4_kubo_lotus_helpers::spawn_loopback_lotus_rpc(Arc::clone(&lotus_response)).await;

    // 1. Configuração inválida (Lotus sem Kubo) e HTTP em loopback sem opt-in devem falhar fechadas.
    let invalid_lotus_only = P4DistributedConfig {
        ipfs_api_url: None,
        lotus_rpc_url: Some(lotus_url.clone()),
        ..P4DistributedConfig::default()
    };
    assert!(
        KuboLotusP4Backend::from_config(&invalid_lotus_only).is_err(),
        "Lotus sem Kubo deve falhar fechado"
    );
    let blocked_cleartext = P4DistributedConfig {
        ipfs_api_url: Some(kubo_url.clone()),
        lotus_rpc_url: Some(lotus_url.clone()),
        allow_cleartext_loopback: false,
        ..P4DistributedConfig::default()
    };
    assert!(
        KuboLotusP4Backend::from_config(&blocked_cleartext).is_err(),
        "HTTP em loopback sem allow_cleartext_loopback deve ser bloqueado pela EndpointPolicy"
    );

    // 2. Configura OmniNodeServer com Kubo + Lotus reais em loopback.
    let distributed_cfg = P4DistributedConfig {
        ipfs_api_url: Some(kubo_url.clone()),
        lotus_rpc_url: Some(lotus_url.clone()),
        lotus_bearer_token: None,
        allow_cleartext_loopback: true,
        ..P4DistributedConfig::default()
    };
    let backend = KuboLotusP4Backend::from_config(&distributed_cfg)
        .expect("construir KuboLotusP4Backend válido")
        .expect("backend distribuído deve estar ativo");

    let (dir, db_path) = unique_temp_db("kubo-lotus-distributed");
    let storage = ChunkStorage::open_with_mode(&db_path, P4StorageMode::StrictAead)
        .expect("abrir armazenamento SQLite WAL P4 estrito");
    let server = OmniNodeServer::new(
        storage,
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        libp2p_identity::Keypair::generate_ed25519(),
        Arc::new(arkhe_p2p_guard::DenyAllAdmissionPolicy),
    )
    .with_distributed_p4_backend(Arc::new(backend));

    // 3. PutEncryptedChunk rejeita plaintext antes de tocar no servidor Kubo.
    let plaintext = b"payload-confidencial-p4-kubo-lotus-omninode";
    let local_cid = CidV1::from_bytes(plaintext).to_string_repr();
    let key = [0x4Bu8; XCHACHA20_KEY_BYTES];
    let (valid_env, valid_ct) =
        seal_encrypted_payload(&key, plaintext).expect("selar payload XChaCha20-Poly1305");

    let forged_plain_env = EncryptedStorageEnvelope {
        version: ENVELOPE_VERSION,
        aead_alg: "none".to_string(),
        nonce: valid_env.nonce.clone(),
        ciphertext_blake3: valid_env.plaintext_blake3.clone(),
        plaintext_blake3: valid_env.plaintext_blake3.clone(),
        cid: String::new(),
        pin_status: PinStatus::Unpinned,
        filecoin_deal_proof: None,
    };
    let forged_resp = server
        .handle_request(OmniNodeRequest::PutEncryptedChunk {
            cid: local_cid.clone(),
            envelope: forged_plain_env,
            ciphertext: plaintext.to_vec(),
        })
        .await;
    assert!(
        matches!(forged_resp, OmniNodeResponse::Error { ref message } if message.contains("FAIL_CLOSED")),
        "PutEncryptedChunk deve rejeitar texto claro antes de enviar ao Kubo, obtido: {forged_resp:?}"
    );
    assert_eq!(
        kubo_state.requests_received.load(Ordering::SeqCst),
        0,
        "nenhuma requisição HTTP pode alcançar o Kubo quando o envelope é inválido"
    );

    // 4. PutEncryptedChunk válido faz upload + pinning real no Kubo HTTP local.
    let put_resp = server
        .handle_request(OmniNodeRequest::PutEncryptedChunk {
            cid: local_cid.clone(),
            envelope: valid_env.clone(),
            ciphertext: valid_ct.clone(),
        })
        .await;
    let pinned_cid = match put_resp {
        OmniNodeResponse::EncryptedChunkStored {
            cid,
            ciphertext_blake3,
        } => {
            assert_eq!(ciphertext_blake3, valid_env.ciphertext_blake3);
            assert!(
                cid.starts_with("bafkrei"),
                "CID retornado deve ser o CID pinado no Kubo, obtido: {cid}"
            );
            cid
        }
        other => panic!("esperado EncryptedChunkStored após pinning no Kubo, obtido: {other:?}"),
    };
    assert_eq!(
        kubo_state.pinned.lock().unwrap().as_slice(),
        std::slice::from_ref(&pinned_cid),
        "Kubo deve ter confirmado /api/v0/pin/add para o ciphertext"
    );
    let stored_in_kubo = kubo_state
        .blobs
        .lock()
        .unwrap()
        .get(&pinned_cid)
        .cloned()
        .expect("ciphertext deve estar armazenado no Kubo");
    assert_eq!(stored_in_kubo, valid_ct);
    assert_ne!(stored_in_kubo, plaintext);

    // 5. GetEncryptedChunk busca do Kubo via /api/v0/cat e valida BLAKE3-256.
    let get_resp = server
        .handle_request(OmniNodeRequest::GetEncryptedChunk {
            cid: pinned_cid.clone(),
        })
        .await;
    match get_resp {
        OmniNodeResponse::EncryptedChunk {
            cid,
            envelope,
            ciphertext,
        } => {
            assert_eq!(cid, pinned_cid);
            assert_eq!(envelope.cid, pinned_cid);
            assert_eq!(envelope.pin_status, PinStatus::Pinned);
            assert_eq!(ciphertext, valid_ct);
            let decrypted = XChaCha20Poly1305ChunkCodec
                .open_chunk(&key, &envelope, &ciphertext)
                .expect("decifrar payload recuperado via Kubo");
            assert_eq!(decrypted, plaintext);
        }
        other => panic!("esperado EncryptedChunk via Kubo, obtido: {other:?}"),
    }

    // 6. Corrupção de 1 bit no /api/v0/cat do Kubo deve falhar fechado na leitura.
    kubo_state.tamper_cat_bit.store(true, Ordering::SeqCst);
    let tampered_get = server
        .handle_request(OmniNodeRequest::GetEncryptedChunk {
            cid: pinned_cid.clone(),
        })
        .await;
    assert!(
        matches!(tampered_get, OmniNodeResponse::Error { ref message } if message.contains("FAIL_CLOSED")),
        "GetEncryptedChunk deve rejeitar ciphertext adulterado retornado pelo Kubo, obtido: {tampered_get:?}"
    );
    kubo_state.tamper_cat_bit.store(false, Ordering::SeqCst);

    // 7. Verificação Filecoin fail-closed:
    // 7a. Prova de inclusão Merkle ausente -> DealVerdict::Hold.
    let query_missing_proof = FilecoinDealQuery {
        deal_id: 777,
        expected_piece_cid: p4_kubo_lotus_helpers::SAMPLE_PIECE_CID.to_string(),
        expected_piece_size: Some(4096),
        expected_provider: Some("f01234".to_string()),
        current_epoch: Some(5000),
        inclusion_proof: None,
    };
    let err_missing_proof = server
        .verify_filecoin_deal(&pinned_cid, &query_missing_proof)
        .await
        .expect_err("prova Merkle ausente deve falhar fechado com DealVerdict::Hold");
    assert!(
        matches!(
            err_missing_proof,
            P4StorageError::UnverifiedDealProof {
                verdict: DealVerdict::Hold,
                ..
            }
        ),
        "esperado DealVerdict::Hold para prova ausente, obtido: {err_missing_proof:?}"
    );

    let merkle_proof =
        p4_kubo_lotus_helpers::build_valid_merkle_proof(&valid_env.ciphertext_blake3);
    let valid_query = FilecoinDealQuery {
        deal_id: 777,
        expected_piece_cid: p4_kubo_lotus_helpers::SAMPLE_PIECE_CID.to_string(),
        expected_piece_size: Some(4096),
        expected_provider: Some("f01234".to_string()),
        current_epoch: Some(5000),
        inclusion_proof: Some(merkle_proof),
    };

    // 7b. Deal ainda não selado (SectorStartEpoch <= 0) -> DealVerdict::Hold.
    *lotus_response.lock().unwrap() = unsealed_deal_json;
    let err_unsealed = server
        .verify_filecoin_deal(&pinned_cid, &valid_query)
        .await
        .expect_err("deal não selado deve falhar fechado com DealVerdict::Hold");
    assert!(
        matches!(
            err_unsealed,
            P4StorageError::UnverifiedDealProof {
                verdict: DealVerdict::Hold,
                ..
            }
        ),
        "esperado DealVerdict::Hold para deal não selado, obtido: {err_unsealed:?}"
    );

    // 7c. Deal punido (SlashEpoch >= 0) -> rejeição fail-closed (DealVerdict::Reject).
    *lotus_response.lock().unwrap() = slashed_deal_json;
    let err_slashed = server
        .verify_filecoin_deal(&pinned_cid, &valid_query)
        .await
        .expect_err("deal slashed deve ser rejeitado fail-closed");
    assert!(
        matches!(
            err_slashed,
            P4StorageError::UnverifiedDealProof {
                verdict: DealVerdict::Reject,
                ..
            }
        ),
        "esperado DealVerdict::Reject para deal slashed, obtido: {err_slashed:?}"
    );
    let rpc_slashed = server
        .handle_request(OmniNodeRequest::VerifyFilecoinDeal {
            cid: pinned_cid.clone(),
            query: valid_query.clone(),
        })
        .await;
    assert!(
        matches!(rpc_slashed, OmniNodeResponse::Error { ref message } if message.contains("FAIL_CLOSED")),
        "RPC VerifyFilecoinDeal deve rejeitar deal slashed fail-closed, obtido: {rpc_slashed:?}"
    );

    // 7d. Deal ativo e selado com prova Merkle válida -> DealVerdict::Verified + persistido no envelope.
    *lotus_response.lock().unwrap() = active_deal_json;
    let rpc_verified = server
        .handle_request(OmniNodeRequest::VerifyFilecoinDeal {
            cid: pinned_cid.clone(),
            query: valid_query.clone(),
        })
        .await;
    match rpc_verified {
        OmniNodeResponse::FilecoinDealVerified { cid, proof } => {
            assert_eq!(cid, pinned_cid);
            assert_eq!(proof.verdict, DealVerdict::Verified);
            assert_eq!(proof.deal_id, 777);
            assert_eq!(proof.piece_cid, p4_kubo_lotus_helpers::SAMPLE_PIECE_CID);
        }
        other => panic!("esperado FilecoinDealVerified, obtido: {other:?}"),
    }

    let get_after_deal = server
        .handle_request(OmniNodeRequest::GetEncryptedChunk {
            cid: pinned_cid.clone(),
        })
        .await;
    match get_after_deal {
        OmniNodeResponse::EncryptedChunk { envelope, .. } => {
            let deal_proof = envelope
                .filecoin_deal_proof
                .expect("envelope recuperado deve conter prova Filecoin verificada");
            assert_eq!(deal_proof.verdict, DealVerdict::Verified);
            assert_eq!(deal_proof.deal_id, 777);
        }
        other => panic!("esperado EncryptedChunk com prova Filecoin, obtido: {other:?}"),
    }

    // 7e. Backend Kubo-only (sem Lotus) retorna DealVerdict::Hold fail-closed na verificação Filecoin.
    let kubo_only_cfg = P4DistributedConfig {
        ipfs_api_url: Some(kubo_url.clone()),
        lotus_rpc_url: None,
        lotus_bearer_token: None,
        allow_cleartext_loopback: true,
        ..P4DistributedConfig::default()
    };
    let kubo_only_backend = KuboLotusP4Backend::from_config(&kubo_only_cfg)
        .expect("construir backend Kubo-only")
        .expect("backend Kubo-only ativo");
    let kubo_only_server = OmniNodeServer::new(
        ChunkStorage::in_memory_with_mode(P4StorageMode::StrictAead).expect("mem storage"),
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        libp2p_identity::Keypair::generate_ed25519(),
        Arc::new(arkhe_p2p_guard::DenyAllAdmissionPolicy),
    )
    .with_distributed_p4_backend(Arc::new(kubo_only_backend));

    let _ = kubo_only_server
        .handle_request(OmniNodeRequest::PutEncryptedChunk {
            cid: local_cid.clone(),
            envelope: valid_env,
            ciphertext: valid_ct,
        })
        .await;
    let err_no_lotus = kubo_only_server
        .verify_filecoin_deal(&local_cid, &valid_query)
        .await
        .expect_err("Kubo-only sem Lotus deve falhar fechado com DealVerdict::Hold");
    assert!(
        matches!(
            err_no_lotus,
            P4StorageError::UnverifiedDealProof {
                verdict: DealVerdict::Hold,
                ..
            }
        ),
        "esperado DealVerdict::Hold sem Lotus, obtido: {err_no_lotus:?}"
    );

    // 8. Status honesto em /healthz para Kubo+Lotus, Kubo-only e binário real omninode-service.
    let monitor_full = OmniNodeHealthMonitor::new(&server);
    let (health_addr_full, health_handle_full) =
        spawn_loopback_health_server_for_monitor("127.0.0.1:0".parse().unwrap(), &monitor_full)
            .await
            .expect("spawn healthz Kubo+Lotus");
    let (status_full, body_full) = http_get_json(health_addr_full, "/healthz")
        .await
        .expect("GET /healthz Kubo+Lotus");
    assert_eq!(status_full, 200);
    assert_eq!(body_full["p4_strict_aead"], true);
    assert_eq!(body_full["p4_storage_backend"], "kubo_ipfs_lotus_filecoin");
    assert_eq!(body_full["p4_ipfs_kubo_configured"], true);
    assert_eq!(body_full["p4_filecoin_lotus_configured"], true);
    health_handle_full.abort();

    let monitor_kubo = OmniNodeHealthMonitor::new(&kubo_only_server);
    let snap_kubo = monitor_kubo.health_snapshot();
    assert_eq!(snap_kubo.p4_storage_backend, "kubo_ipfs");
    assert!(snap_kubo.p4_ipfs_kubo_configured);
    assert!(!snap_kubo.p4_filecoin_lotus_configured);

    let bin = env!("CARGO_BIN_EXE_omninode-service");
    let daemon_health_addr = reserve_loopback_addr();
    let (daemon_dir, _) = unique_temp_db("daemon-kubo-lotus-healthz");
    std::fs::create_dir_all(&daemon_dir).expect("criar dir temporário daemon");
    let mut child = Command::new(bin)
        .args([
            "--allow-volatile-state",
            "--allow-insecure-no-kya-handshake",
        ])
        .env("OMNINODE_PORT", "0")
        .env(
            "OMNINODE_IDENTITY_KEY_PATH",
            daemon_dir.join("omninode-identity.key"),
        )
        .env("OMNINODE_HEALTH_ADDR", daemon_health_addr.to_string())
        .env("OMNINODE_IPFS_API_URL", &kubo_url)
        .env("OMNINODE_LOTUS_RPC_URL", &lotus_url)
        .env("OMNINODE_P4_ALLOW_CLEARTEXT_LOOPBACK", "true")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("iniciar omninode-service com OMNINODE_IPFS_API_URL e OMNINODE_LOTUS_RPC_URL");

    wait_for_readyz(daemon_health_addr, std::time::Duration::from_secs(10)).await;
    let (daemon_status, daemon_body) = http_get_json(daemon_health_addr, "/healthz")
        .await
        .expect("consultar /healthz do daemon com Kubo+Lotus");
    assert_eq!(daemon_status, 200);
    assert_eq!(daemon_body["p4_strict_aead"], true);
    assert_eq!(
        daemon_body["p4_storage_backend"],
        "kubo_ipfs_lotus_filecoin"
    );
    assert_eq!(daemon_body["p4_ipfs_kubo_configured"], true);
    assert_eq!(daemon_body["p4_filecoin_lotus_configured"], true);
    terminate_child(&mut child);

    // Daemon com OMNINODE_LOTUS_RPC_URL sem OMNINODE_IPFS_API_URL deve recusar inicialização (fail-closed).
    let bad_status = Command::new(bin)
        .args([
            "--allow-volatile-state",
            "--allow-insecure-no-kya-handshake",
        ])
        .env("OMNINODE_PORT", "0")
        .env(
            "OMNINODE_IDENTITY_KEY_PATH",
            daemon_dir.join("bad-identity.key"),
        )
        .env("OMNINODE_LOTUS_RPC_URL", &lotus_url)
        .env("OMNINODE_P4_ALLOW_CLEARTEXT_LOOPBACK", "true")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("executar omninode-service com Lotus sem Kubo");
    assert!(
        !bad_status.success(),
        "omninode-service deve falhar fechado quando OMNINODE_LOTUS_RPC_URL está definido sem OMNINODE_IPFS_API_URL"
    );

    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&daemon_dir);
}

/// Teste de consumidor e negativo *fail-closed* para consistência de variáveis de ambiente P4:
/// 1. `P4DistributedConfig::from_lookup` aceita os nomes canônicos (`OMNINODE_P4_*`) e os aliases
///    legados (`OMNINODE_IPFS_ALLOW_CLEARTEXT_LOOPBACK`, `OMNINODE_IPFS_MAX_BYTES`);
/// 2. Valores idênticos entre nome canônico e alias são aceitos;
/// 3. Qualquer conflito ou valor malformado entre os dois nomes falha fechado (`FAIL_CLOSED`).
#[test]
fn p4_distributed_config_accepts_ipfs_aliases_and_fails_closed_on_conflict() {
    use arkhe_p2p::p4_storage::DEFAULT_MAX_STORAGE_BYTES;
    use omninode_service::storage::{
        P4DistributedConfig, OMNINODE_IPFS_ALLOW_CLEARTEXT_LOOPBACK_ENV, OMNINODE_IPFS_API_URL_ENV,
        OMNINODE_IPFS_MAX_BYTES_ENV, OMNINODE_LOTUS_RPC_URL_ENV,
        OMNINODE_P4_ALLOW_CLEARTEXT_LOOPBACK_ENV, OMNINODE_P4_MAX_STORAGE_BYTES_ENV,
    };
    use std::collections::HashMap;

    let make_lookup = |pairs: &[(&str, &str)]| {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |key: &str| -> Result<Option<String>, String> { Ok(map.get(key).cloned()) }
    };

    // 1. Apenas aliases legados OMNINODE_IPFS_* -> aceitos por P4DistributedConfig.
    let alias_only = P4DistributedConfig::from_lookup(make_lookup(&[
        (OMNINODE_IPFS_API_URL_ENV, "http://127.0.0.1:5001"),
        (OMNINODE_IPFS_ALLOW_CLEARTEXT_LOOPBACK_ENV, "true"),
        (OMNINODE_IPFS_MAX_BYTES_ENV, "65536"),
    ]))
    .expect("aliases OMNINODE_IPFS_* devem ser aceitos por P4DistributedConfig");
    assert_eq!(
        alias_only.ipfs_api_url.as_deref(),
        Some("http://127.0.0.1:5001")
    );
    assert!(alias_only.allow_cleartext_loopback);
    assert_eq!(alias_only.max_storage_bytes, 65_536);

    // 2. Apenas nomes canônicos OMNINODE_P4_* -> aceitos normalmente.
    let primary_only = P4DistributedConfig::from_lookup(make_lookup(&[
        (OMNINODE_IPFS_API_URL_ENV, "http://127.0.0.1:5001"),
        (OMNINODE_LOTUS_RPC_URL_ENV, "http://127.0.0.1:1234/rpc/v0"),
        (OMNINODE_P4_ALLOW_CLEARTEXT_LOOPBACK_ENV, "1"),
        (OMNINODE_P4_MAX_STORAGE_BYTES_ENV, "131072"),
    ]))
    .expect("variáveis canônicas OMNINODE_P4_* devem ser aceitas");
    assert!(primary_only.allow_cleartext_loopback);
    assert_eq!(primary_only.max_storage_bytes, 131_072);

    // 3. Ambos definidos com valores idênticos (incluindo representações booleanas equivalentes) -> aceitos.
    let consistent_both = P4DistributedConfig::from_lookup(make_lookup(&[
        (OMNINODE_IPFS_API_URL_ENV, "http://127.0.0.1:5001"),
        (OMNINODE_P4_ALLOW_CLEARTEXT_LOOPBACK_ENV, "1"),
        (OMNINODE_IPFS_ALLOW_CLEARTEXT_LOOPBACK_ENV, "true"),
        (OMNINODE_P4_MAX_STORAGE_BYTES_ENV, "32768"),
        (OMNINODE_IPFS_MAX_BYTES_ENV, "32768"),
    ]))
    .expect("valores idênticos entre nome canônico e alias devem ser aceitos");
    assert!(consistent_both.allow_cleartext_loopback);
    assert_eq!(consistent_both.max_storage_bytes, 32_768);

    // 4. Conflito em allow_cleartext_loopback -> falha fechado (FAIL_CLOSED).
    let err_bool_conflict = P4DistributedConfig::from_lookup(make_lookup(&[
        (OMNINODE_IPFS_API_URL_ENV, "http://127.0.0.1:5001"),
        (OMNINODE_P4_ALLOW_CLEARTEXT_LOOPBACK_ENV, "true"),
        (OMNINODE_IPFS_ALLOW_CLEARTEXT_LOOPBACK_ENV, "false"),
    ]))
    .expect_err("conflito entre OMNINODE_P4_ALLOW_CLEARTEXT_LOOPBACK e OMNINODE_IPFS_ALLOW_CLEARTEXT_LOOPBACK deve falhar fechado");
    assert!(
        err_bool_conflict.contains("FAIL_CLOSED") && err_bool_conflict.contains("conflito"),
        "esperado erro FAIL_CLOSED de conflito booleano, obtido: {err_bool_conflict}"
    );

    // 5. Conflito em max_storage_bytes / max_bytes -> falha fechado (FAIL_CLOSED).
    let err_bytes_conflict = P4DistributedConfig::from_lookup(make_lookup(&[
        (OMNINODE_IPFS_API_URL_ENV, "http://127.0.0.1:5001"),
        (OMNINODE_P4_MAX_STORAGE_BYTES_ENV, "4096"),
        (OMNINODE_IPFS_MAX_BYTES_ENV, "8192"),
    ]))
    .expect_err("conflito entre OMNINODE_P4_MAX_STORAGE_BYTES e OMNINODE_IPFS_MAX_BYTES deve falhar fechado");
    assert!(
        err_bytes_conflict.contains("FAIL_CLOSED") && err_bytes_conflict.contains("conflito"),
        "esperado erro FAIL_CLOSED de conflito de tamanho máximo, obtido: {err_bytes_conflict}"
    );

    // 6. Alias malformado mesmo quando a variável canônica é válida -> falha fechado.
    let err_malformed_alias_bool = P4DistributedConfig::from_lookup(make_lookup(&[
        (OMNINODE_P4_ALLOW_CLEARTEXT_LOOPBACK_ENV, "true"),
        (OMNINODE_IPFS_ALLOW_CLEARTEXT_LOOPBACK_ENV, "talvez"),
    ]))
    .expect_err("alias booleano malformado deve falhar fechado mesmo com canônico válido");
    assert!(
        err_malformed_alias_bool.contains(OMNINODE_IPFS_ALLOW_CLEARTEXT_LOOPBACK_ENV),
        "erro deve identificar a variável inválida, obtido: {err_malformed_alias_bool}"
    );

    let err_malformed_alias_bytes = P4DistributedConfig::from_lookup(make_lookup(&[
        (OMNINODE_P4_MAX_STORAGE_BYTES_ENV, "4096"),
        (OMNINODE_IPFS_MAX_BYTES_ENV, "nao-inteiro"),
    ]))
    .expect_err("alias numérico malformado deve falhar fechado mesmo com canônico válido");
    assert!(
        err_malformed_alias_bytes.contains(OMNINODE_IPFS_MAX_BYTES_ENV),
        "erro deve identificar a variável inválida, obtido: {err_malformed_alias_bytes}"
    );

    // 7. Alias fora do intervalo permitido (0 ou > DEFAULT_MAX_STORAGE_BYTES) -> falha fechado.
    assert!(
        P4DistributedConfig::from_lookup(make_lookup(&[(OMNINODE_IPFS_MAX_BYTES_ENV, "0")]))
            .is_err(),
        "OMNINODE_IPFS_MAX_BYTES=0 deve falhar fechado"
    );
    let over_limit = (DEFAULT_MAX_STORAGE_BYTES + 1).to_string();
    assert!(
        P4DistributedConfig::from_lookup(make_lookup(&[(
            OMNINODE_IPFS_MAX_BYTES_ENV,
            over_limit.as_str()
        )]))
        .is_err(),
        "OMNINODE_IPFS_MAX_BYTES acima do limite padrão deve falhar fechado"
    );
}

/// Teste de consumidor E2E no binário real `omninode-service`:
/// 1. Boot com aliases legados (`OMNINODE_IPFS_ALLOW_CLEARTEXT_LOOPBACK=true` e
///    `OMNINODE_IPFS_MAX_BYTES=65536`) acopla o backend distribuído Kubo+Lotus em `/healthz`
///    sem emitir o log contraditório do caminho redundante removido de `main.rs`;
/// 2. Boot com conflito entre `OMNINODE_P4_*` e `OMNINODE_IPFS_*` falha fechado no startup.
#[tokio::test]
async fn omninode_binary_honors_p4_ipfs_aliases_without_contradictory_log_and_rejects_conflicts() {
    use std::process::{Command, Stdio};
    use std::sync::Mutex;

    let (kubo_url, _kubo_state) = p4_kubo_lotus_helpers::spawn_loopback_kubo_server().await;
    let lotus_url =
        p4_kubo_lotus_helpers::spawn_loopback_lotus_rpc(Arc::new(Mutex::new("{}".to_string())))
            .await;

    let bin = env!("CARGO_BIN_EXE_omninode-service");
    let health_addr = reserve_loopback_addr();
    let (dir, _) = unique_temp_db("daemon-p4-env-aliases");
    std::fs::create_dir_all(&dir).expect("criar diretório temporário para teste de aliases P4");

    // 1. Boot usando exclusivamente os aliases OMNINODE_IPFS_ALLOW_CLEARTEXT_LOOPBACK e OMNINODE_IPFS_MAX_BYTES.
    let mut child = Command::new(bin)
        .args([
            "--allow-volatile-state",
            "--allow-insecure-no-kya-handshake",
        ])
        .env("OMNINODE_PORT", "0")
        .env("OMNINODE_IDENTITY_KEY_PATH", dir.join("alias-identity.key"))
        .env("OMNINODE_HEALTH_ADDR", health_addr.to_string())
        .env("OMNINODE_IPFS_API_URL", &kubo_url)
        .env("OMNINODE_LOTUS_RPC_URL", &lotus_url)
        .env_remove("OMNINODE_P4_ALLOW_CLEARTEXT_LOOPBACK")
        .env_remove("OMNINODE_P4_MAX_STORAGE_BYTES")
        .env("OMNINODE_IPFS_ALLOW_CLEARTEXT_LOOPBACK", "true")
        .env("OMNINODE_IPFS_MAX_BYTES", "65536")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("iniciar omninode-service com aliases OMNINODE_IPFS_*");

    wait_for_readyz(health_addr, std::time::Duration::from_secs(10)).await;
    let (status, body) = http_get_json(health_addr, "/healthz")
        .await
        .expect("consultar /healthz com aliases OMNINODE_IPFS_*");
    assert_eq!(status, 200);
    assert_eq!(body["p4_storage_backend"], "kubo_ipfs_lotus_filecoin");
    assert_eq!(body["p4_ipfs_kubo_configured"], true);
    assert_eq!(body["p4_filecoin_lotus_configured"], true);

    terminate_child(&mut child);
    let output = child
        .wait_with_output()
        .expect("coletar stdout/stderr do omninode-service");
    let combined_logs = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !combined_logs.contains("Cliente KuboIpfsClient acoplado ao ChunkStorage"),
        "caminho redundante IpfsPinningConfig não deve mais ser executado nem logar mensagem contraditória no boot; logs:\n{combined_logs}"
    );
    assert!(
        !combined_logs.contains("DealVerdict::Hold até fase 2"),
        "log contraditório de Filecoin em DealVerdict::Hold até fase 2 não deve mais aparecer no boot; logs:\n{combined_logs}"
    );

    // 2. Conflito entre OMNINODE_P4_ALLOW_CLEARTEXT_LOOPBACK e OMNINODE_IPFS_ALLOW_CLEARTEXT_LOOPBACK -> fail-closed.
    let conflict_bool = Command::new(bin)
        .args([
            "--allow-volatile-state",
            "--allow-insecure-no-kya-handshake",
        ])
        .env("OMNINODE_PORT", "0")
        .env("OMNINODE_IDENTITY_KEY_PATH", dir.join("conflict-bool.key"))
        .env("OMNINODE_IPFS_API_URL", &kubo_url)
        .env("OMNINODE_P4_ALLOW_CLEARTEXT_LOOPBACK", "true")
        .env("OMNINODE_IPFS_ALLOW_CLEARTEXT_LOOPBACK", "false")
        .output()
        .expect("executar omninode-service com conflito booleano de env vars P4");
    assert!(
        !conflict_bool.status.success(),
        "omninode-service deve falhar fechado diante de conflito em allow_cleartext_loopback"
    );
    let stderr_bool = String::from_utf8_lossy(&conflict_bool.stderr);
    assert!(
        stderr_bool.contains("FAIL_CLOSED") && stderr_bool.contains("conflito"),
        "stderr deve reportar conflito FAIL_CLOSED, obtido: {stderr_bool}"
    );

    // 3. Conflito entre OMNINODE_P4_MAX_STORAGE_BYTES e OMNINODE_IPFS_MAX_BYTES -> fail-closed.
    let conflict_bytes = Command::new(bin)
        .args([
            "--allow-volatile-state",
            "--allow-insecure-no-kya-handshake",
        ])
        .env("OMNINODE_PORT", "0")
        .env("OMNINODE_IDENTITY_KEY_PATH", dir.join("conflict-bytes.key"))
        .env("OMNINODE_IPFS_API_URL", &kubo_url)
        .env("OMNINODE_P4_ALLOW_CLEARTEXT_LOOPBACK", "true")
        .env("OMNINODE_P4_MAX_STORAGE_BYTES", "4096")
        .env("OMNINODE_IPFS_MAX_BYTES", "8192")
        .output()
        .expect("executar omninode-service com conflito de max_bytes P4");
    assert!(
        !conflict_bytes.status.success(),
        "omninode-service deve falhar fechado diante de conflito em max_storage_bytes/max_bytes"
    );
    let stderr_bytes = String::from_utf8_lossy(&conflict_bytes.stderr);
    assert!(
        stderr_bytes.contains("FAIL_CLOSED") && stderr_bytes.contains("conflito"),
        "stderr deve reportar conflito FAIL_CLOSED, obtido: {stderr_bytes}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

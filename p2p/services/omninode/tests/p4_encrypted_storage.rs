//! Testes de integração canônicos do plano P4 no `omninode-service`:
//! cifragem AEAD `XChaCha20-Poly1305` + verificação de digest `BLAKE3-256` em `put_chunk`/`get_chunk`
//! e flag *fail-closed* do adaptador Filecoin Fase 4B (`I-07`, `I-08`, `P2P-AC16..AC18`).

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use arkhe_omninode_client::CidV1;
use arkhe_p2p::p4_storage::{
    open_encrypted_payload, seal_encrypted_payload, DealVerdict, FilecoinDealQuery,
    FilecoinPhase4bConfig, FilecoinProofVerifier, GatedFilecoinProofVerifier, P4StorageError,
};
use arkhe_p2p::EndpointPolicy;
use omninode_service::storage::{ChunkStorage, ChunkStorageError};
use rusqlite::{params, Connection};

fn unique_db_path(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("relógio do sistema válido")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "arkhe-omninode-p4-{label}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("criar diretório temporário");
    dir.join("omninode-p4.db")
}

#[test]
fn neg_omninode_rejects_unencrypted_or_tampered_chunk_digest() {
    let db_path = unique_db_path("aead-fail-closed");
    let storage =
        ChunkStorage::open_encrypted(&db_path).expect("abrir armazenamento SQLite WAL P4");

    // 1. Tentativa de gravar chunk em texto claro deve falhar fechado e não persistir nada.
    let raw_plaintext = b"dados-sensiveis-em-texto-claro-proibidos".to_vec();
    let raw_cid = CidV1::from_bytes(&raw_plaintext);
    let put_plain_err = storage
        .put(raw_cid.clone(), raw_plaintext)
        .expect_err("put_chunk deve rejeitar payload sem enquadramento AEAD P4");
    assert!(
        matches!(
            put_plain_err,
            ChunkStorageError::UnencryptedChunkRejected(_)
        ),
        "esperado UnencryptedChunkRejected, obtido: {put_plain_err:?}"
    );
    assert_eq!(
        storage.get(&raw_cid).expect("leitura de CID ausente"),
        None,
        "payload em texto claro rejeitado não pode existir no SQLite"
    );

    // 2. Chunk cifrado no formato canônico P4 (XChaCha20-Poly1305 + BLAKE3-256) é aceito e
    //    recuperado com integridade verificada.
    let key = [0x42u8; 32];
    let plaintext = b"carga-util-cifrada-xchacha20-poly1305-blake3";
    let (envelope, ciphertext) =
        seal_encrypted_payload(&key, plaintext).expect("cifragem AEAD P4 canônica");
    let chunk_cid = CidV1::from_bytes(&ciphertext);

    // 2a. Envelope válido com ciphertext adulterado antes da escrita falha fechado com DigestMismatch.
    let mut tampered_ct = ciphertext.clone();
    tampered_ct[0] ^= 0xFF;
    let put_tampered_err = storage
        .put_encrypted_chunk(chunk_cid.clone(), &envelope, &tampered_ct)
        .expect_err("put_encrypted_chunk deve rejeitar divergência de digest BLAKE3");
    assert!(
        matches!(put_tampered_err, ChunkStorageError::DigestMismatch(_)),
        "esperado DigestMismatch na escrita adulterada, obtido: {put_tampered_err:?}"
    );

    // 2b. Escrita e leitura válidas funcionam ponta a ponta e decifram o plaintext original.
    storage
        .put_encrypted_chunk(chunk_cid.clone(), &envelope, &ciphertext)
        .expect("chunk AEAD P4 válido deve ser persistido");
    let (loaded_env, loaded_ct) = storage
        .get_encrypted_chunk(&chunk_cid)
        .expect("leitura AEAD P4 deve validar digest BLAKE3")
        .expect("chunk persistido deve existir");
    assert_eq!(loaded_env, envelope);
    assert_eq!(loaded_ct, ciphertext);
    let recovered = open_encrypted_payload(&key, &loaded_env, &loaded_ct)
        .expect("decifragem AEAD P4 + verificação BLAKE3 deve recuperar plaintext");
    assert_eq!(recovered, plaintext);

    // 3. Adulteração direta em disco no SQLite (bit-flip no último byte do ciphertext)
    //    deve fazer get_chunk / get_encrypted_chunk falharem fechado com DigestMismatch.
    {
        let raw_conn = Connection::open(&db_path).expect("abrir SQLite diretamente para adulterar");
        let cid_str = chunk_cid.to_string_repr();
        let mut stored: Vec<u8> = raw_conn
            .query_row(
                "SELECT data FROM omninode_chunks WHERE cid = ?1",
                params![cid_str.as_str()],
                |row| row.get(0),
            )
            .expect("ler frame armazenado");
        let last = stored.last_mut().expect("frame não vazio");
        *last ^= 0x01;
        raw_conn
            .execute(
                "UPDATE omninode_chunks SET data = ?1 WHERE cid = ?2",
                params![stored, cid_str.as_str()],
            )
            .expect("gravar frame adulterado em disco");
    }

    let get_tampered_err = storage
        .get(&chunk_cid)
        .expect_err("get_chunk deve detectar bit-flip em disco e falhar fechado");
    assert!(
        matches!(get_tampered_err, ChunkStorageError::DigestMismatch(_)),
        "esperado DigestMismatch na leitura adulterada, obtido: {get_tampered_err:?}"
    );
    let get_enc_tampered_err = storage
        .get_encrypted_chunk(&chunk_cid)
        .expect_err("get_encrypted_chunk deve falhar fechado sob bit-flip em disco");
    assert!(matches!(
        get_enc_tampered_err,
        ChunkStorageError::DigestMismatch(_)
    ));

    if let Some(parent) = db_path.parent() {
        let _ = std::fs::remove_dir_all(parent);
    }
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

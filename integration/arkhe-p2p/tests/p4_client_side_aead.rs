//! Testes de integração fail-closed para cifragem AEAD *client-side* em Armazenamento
//! Distribuído P4 (`I-07` / `P2P-AC16`).

use arkhe_p2p::p4_aead::{
    AeadP4UploadGuard, ClientSideAeadEnvelope, EncryptedP4Object, P4AeadError, P4CipherSuite,
    P4ClientKeyMaterial, P4StorageUploader, P4UploadPayload, P4UploadReceipt,
    P4_AEAD_ENVELOPE_MAGIC, P4_AEAD_ENVELOPE_VERSION,
};
use std::collections::BTreeMap;
use std::sync::Mutex;

#[derive(Default)]
struct RecordingGatewayUploader {
    uploaded: Mutex<Vec<EncryptedP4Object>>,
}

impl RecordingGatewayUploader {
    fn count(&self) -> usize {
        self.uploaded.lock().unwrap().len()
    }

    fn last(&self) -> Option<EncryptedP4Object> {
        self.uploaded.lock().unwrap().last().cloned()
    }
}

impl P4StorageUploader for RecordingGatewayUploader {
    fn upload_encrypted(&self, object: &EncryptedP4Object) -> Result<P4UploadReceipt, P4AeadError> {
        let mut guard = self.uploaded.lock().unwrap();
        let idx = guard.len();
        guard.push(object.clone());
        Ok(P4UploadReceipt {
            gateway_cid: format!(
                "bafy-p4-enc-{idx}-{}",
                &hex::encode(object.envelope().ciphertext_blake3())[..16]
            ),
            ciphertext_blake3: object.envelope().ciphertext_blake3(),
            bytes_stored: object.wire_bytes().len(),
        })
    }
}

fn sample_key() -> P4ClientKeyMaterial {
    P4ClientKeyMaterial::new([0x42u8; 32]).expect("chave válida")
}

fn safe_gateway_metadata() -> BTreeMap<String, String> {
    let mut meta = BTreeMap::new();
    meta.insert(
        "content-type".to_owned(),
        "application/vnd.arkhe.p4-aead+bin".to_owned(),
    );
    meta.insert("x-ipfs-pin".to_owned(), "true".to_owned());
    meta.insert("x-filecoin-deal-class".to_owned(), "standard".to_owned());
    meta
}

/// Teste negativo obrigatório (`I-07` / `P2P-AC16`):
/// Qualquer tentativa de enviar payload em claro (sem envelope AEAD autenticado)
/// para o gateway P4 deve ser bloqueada fail-closed e nunca alcançar o uploader.
#[test]
fn neg_p4_plaintext_payload_upload_must_be_blocked() {
    let guard = AeadP4UploadGuard::new(RecordingGatewayUploader::default());
    let sensitive_plaintext =
        b"{\"secret_evidence\":\"dados-confidenciais-sem-cifragem\"}".to_vec();

    // 1. Tentativa direta via variante Plaintext.
    let err_direct = guard
        .upload_payload(
            P4UploadPayload::Plaintext(sensitive_plaintext.clone()),
            safe_gateway_metadata(),
        )
        .expect_err("payload em claro deve ser rejeitado fail-closed");
    assert_eq!(err_direct, P4AeadError::PlaintextUploadForbidden);

    // 2. Tentativa disfarçada via RawWireBytes sem envelope AEAD selado.
    let err_raw = guard
        .upload_payload(
            P4UploadPayload::RawWireBytes(sensitive_plaintext),
            safe_gateway_metadata(),
        )
        .expect_err("bytes brutos em claro sem envelope AEAD devem ser rejeitados");
    assert_eq!(err_raw, P4AeadError::PlaintextUploadForbidden);

    // 3. Nenhum byte pode ter chegado ao gateway IPFS/Filecoin.
    assert_eq!(
        guard.uploader().count(),
        0,
        "gateway não pode receber nenhum upload quando payload em claro é bloqueado"
    );
}

#[test]
fn neg_p4_cleartext_key_in_gateway_metadata_must_be_blocked() {
    let guard = AeadP4UploadGuard::new(RecordingGatewayUploader::default());
    let key_bytes = [0xA5u8; 32];
    let key = P4ClientKeyMaterial::new(key_bytes).unwrap();
    let plaintext = b"evidencia-p4-protegida";

    // 1. Nome de cabeçalho/metadado proibido (ex.: x-arkhe-encryption-key, chk_key, Authorization).
    for forbidden_header in [
        "x-arkhe-encryption-key",
        "decrypt_key",
        "x-chk-key",
        "Authorization",
        "x-client-secret",
    ] {
        let mut meta = safe_gateway_metadata();
        meta.insert(forbidden_header.to_owned(), "valor-qualquer".to_owned());
        let err = guard
            .encrypt_and_upload(&key, "cid-001", "scope/evidence", plaintext, meta)
            .expect_err("header de chave em claro deve ser bloqueado");
        assert!(
            matches!(err, P4AeadError::CleartextKeyMaterialForbidden(_)),
            "esperado CleartextKeyMaterialForbidden para '{forbidden_header}', obtido {err:?}"
        );
    }

    // 2. Vazamento da chave mestre em hex dentro de metadado aparentemente benigno.
    let mut meta_hex = safe_gateway_metadata();
    meta_hex.insert(
        "x-custom-tag".to_owned(),
        format!("tag-{}", hex::encode(key_bytes)),
    );
    let err_hex = guard
        .encrypt_and_upload(&key, "cid-002", "scope/evidence", plaintext, meta_hex)
        .expect_err("chave mestre em hex nos metadados deve ser bloqueada");
    assert!(matches!(
        err_hex,
        P4AeadError::CleartextKeyMaterialForbidden(_)
    ));

    // 3. Vazamento de chave CHK em claro dentro de um locator `nhash1...` (TLV 5).
    let mut meta_nhash = safe_gateway_metadata();
    meta_nhash.insert(
        "x-origin-locator".to_owned(),
        "nhash1qqs0w5kv22as6p4a5fawc8a68wlulwfuq0v0aht8ekpp0wuqhzjdpuq9yznl7ngtx7cpslhfu6g583qsq4xx9r0dhfj36eycgjftlqmvd9t7xkk84gu"
            .to_owned(),
    );
    let err_nhash = guard
        .encrypt_and_upload(&key, "cid-003", "scope/evidence", plaintext, meta_nhash)
        .expect_err("nhash com chave CHK em claro (TLV 5) nos metadados deve ser bloqueado");
    assert!(matches!(
        err_nhash,
        P4AeadError::CleartextKeyMaterialForbidden(_)
    ));

    // 4. Marcador PEM de chave privada nos metadados.
    let mut meta_pem = safe_gateway_metadata();
    meta_pem.insert(
        "x-note".to_owned(),
        "-----BEGIN PRIVATE KEY-----abc".to_owned(),
    );
    let err_pem = guard
        .encrypt_and_upload(&key, "cid-004", "scope/evidence", plaintext, meta_pem)
        .expect_err("marcador PEM de chave privada deve ser bloqueado");
    assert!(matches!(
        err_pem,
        P4AeadError::CleartextKeyMaterialForbidden(_)
    ));

    assert_eq!(
        guard.uploader().count(),
        0,
        "nenhum upload deve ser efetuado quando há vazamento de chave em metadados"
    );
}

#[test]
fn pos_p4_client_side_aead_roundtrip_encrypt_upload_and_decrypt_verify() {
    let guard = AeadP4UploadGuard::new(RecordingGatewayUploader::default());
    let key = sample_key();
    let plaintext = b"artefato-canonico-arkhe-p4-com-integridade-blake3-e-aead";
    let expected_b3 = *blake3::hash(plaintext).as_bytes();

    let (envelope_1, receipt_1) = guard
        .encrypt_and_upload(
            &key,
            "bafy-object-001",
            "tenant-alpha/evidence-v1",
            plaintext,
            safe_gateway_metadata(),
        )
        .expect("upload cifrado deve ter sucesso");

    assert_eq!(envelope_1.version(), P4_AEAD_ENVELOPE_VERSION);
    assert_eq!(envelope_1.cipher_suite(), P4CipherSuite::Aes256Gcm);
    assert_eq!(envelope_1.plaintext_blake3(), expected_b3);
    assert_eq!(receipt_1.ciphertext_blake3, envelope_1.ciphertext_blake3());
    assert_eq!(guard.uploader().count(), 1);

    // Verifica que o objeto recebido pelo gateway não contém o plaintext nem a chave em claro.
    let stored = guard.uploader().last().expect("objeto gravado");
    assert!(stored.wire_bytes().starts_with(P4_AEAD_ENVELOPE_MAGIC));
    assert!(
        !stored
            .wire_bytes()
            .windows(plaintext.len())
            .any(|w| w == plaintext),
        "wire bytes enviados ao gateway jamais podem conter o plaintext em claro"
    );

    // Simula leitura do gateway via wire bytes e decifragem + verificação AEAD/BLAKE3.
    let decoded = ClientSideAeadEnvelope::from_wire_bytes(stored.wire_bytes())
        .expect("wire bytes canônicos devem decodificar");
    let recovered = guard
        .decrypt_and_verify(
            &key,
            &decoded,
            "bafy-object-001",
            "tenant-alpha/evidence-v1",
            Some(expected_b3),
        )
        .expect("decifragem e verificação AEAD + BLAKE3 devem passar");
    assert_eq!(recovered, plaintext);

    // Segundo upload do mesmo plaintext deve gerar nonce único e ciphertext distinto.
    let (envelope_2, _) = guard
        .encrypt_and_upload(
            &key,
            "bafy-object-001",
            "tenant-alpha/evidence-v1",
            plaintext,
            safe_gateway_metadata(),
        )
        .expect("segundo upload com nonce fresco deve ter sucesso");
    assert_ne!(envelope_1.nonce(), envelope_2.nonce());
    assert_ne!(envelope_1.ciphertext(), envelope_2.ciphertext());
}

#[test]
fn neg_p4_tampered_ciphertext_or_divergent_aad_must_be_rejected() {
    let guard = AeadP4UploadGuard::new(RecordingGatewayUploader::default());
    let key = sample_key();
    let wrong_key = P4ClientKeyMaterial::new([0x99u8; 32]).unwrap();
    let plaintext = b"carga-critica-autenticada-p4";
    let expected_b3 = *blake3::hash(plaintext).as_bytes();

    let (envelope, _) = guard
        .encrypt_and_upload(
            &key,
            "cid-integrity-1",
            "scope/prod",
            plaintext,
            safe_gateway_metadata(),
        )
        .unwrap();

    // 1. AAD divergente: content_id diferente.
    assert_eq!(
        guard.decrypt_and_verify(
            &key,
            &envelope,
            "cid-integrity-2",
            "scope/prod",
            Some(expected_b3)
        ),
        Err(P4AeadError::AeadAuthenticationFailed)
    );

    // 2. AAD divergente: object_scope diferente.
    assert_eq!(
        guard.decrypt_and_verify(
            &key,
            &envelope,
            "cid-integrity-1",
            "scope/staging",
            Some(expected_b3)
        ),
        Err(P4AeadError::AeadAuthenticationFailed)
    );

    // 3. Chave errada.
    assert_eq!(
        guard.decrypt_and_verify(
            &wrong_key,
            &envelope,
            "cid-integrity-1",
            "scope/prod",
            Some(expected_b3)
        ),
        Err(P4AeadError::AeadAuthenticationFailed)
    );

    // 4. Digest BLAKE3 esperado divergente.
    let mut wrong_b3 = expected_b3;
    wrong_b3[0] ^= 0x01;
    assert!(matches!(
        guard.decrypt_and_verify(
            &key,
            &envelope,
            "cid-integrity-1",
            "scope/prod",
            Some(wrong_b3)
        ),
        Err(P4AeadError::Blake3IntegrityMismatch(_))
    ));

    // 5. Adulteração de 1 bit no ciphertext serializado no formato wire (rejeitado por BLAKE3).
    let mut tampered_wire = envelope.to_wire_bytes().unwrap();
    let last_idx = tampered_wire.len() - 1;
    tampered_wire[last_idx] ^= 0x01;
    assert!(matches!(
        ClientSideAeadEnvelope::from_wire_bytes(&tampered_wire),
        Err(P4AeadError::Blake3IntegrityMismatch(_))
    ));

    // 6. Adulteração de 1 bit no ciphertext + recálculo malicioso do ciphertext_blake3
    //    (deve ainda ser rejeitado pela tag AEAD AES-256-GCM na decifragem).
    let mut forged_wire = envelope.to_wire_bytes().unwrap();
    let ct_last = forged_wire.len() - 1;
    forged_wire[ct_last] ^= 0x80;
    // Recalcula e sobrescreve o campo ciphertext_blake3 (offset 9+1+1+12 = 23..55)
    let ct_start = forged_wire.len() - envelope.ciphertext().len();
    let forged_ct_b3 = blake3::hash(&forged_wire[ct_start..]);
    forged_wire[23..55].copy_from_slice(forged_ct_b3.as_bytes());
    let decoded_forged = ClientSideAeadEnvelope::from_wire_bytes(&forged_wire).unwrap();
    assert_eq!(
        guard.decrypt_and_verify(
            &key,
            &decoded_forged,
            "cid-integrity-1",
            "scope/prod",
            Some(expected_b3)
        ),
        Err(P4AeadError::AeadAuthenticationFailed)
    );
}

#[test]
fn neg_p4_zero_key_zero_nonce_and_nonce_reuse_must_be_blocked() {
    // Chave nula rejeitada.
    assert!(matches!(
        P4ClientKeyMaterial::new([0u8; 32]),
        Err(P4AeadError::InvalidInput(_))
    ));

    let key = sample_key();
    // Nonce nulo rejeitado.
    assert!(matches!(
        ClientSideAeadEnvelope::seal_with_nonce(&key, "cid-z", "scope-z", [0u8; 12], b"abc"),
        Err(P4AeadError::InvalidInput(_))
    ));

    // Reutilização do mesmo nonce para o mesmo (content_id, object_scope) rejeitada pelo guard.
    let guard = AeadP4UploadGuard::new(RecordingGatewayUploader::default());
    let fixed_nonce = [0x11u8; 12];
    let env1 =
        ClientSideAeadEnvelope::seal_with_nonce(&key, "cid-dup", "scope-dup", fixed_nonce, b"m1")
            .unwrap();
    let env2 =
        ClientSideAeadEnvelope::seal_with_nonce(&key, "cid-dup", "scope-dup", fixed_nonce, b"m2")
            .unwrap();

    guard
        .upload_payload(P4UploadPayload::Encrypted(env1), safe_gateway_metadata())
        .expect("primeiro uso do nonce deve passar");
    let err = guard
        .upload_payload(P4UploadPayload::Encrypted(env2), safe_gateway_metadata())
        .expect_err("reutilização de nonce deve ser bloqueada fail-closed");
    assert_eq!(err, P4AeadError::NonceReuseDetected);
    assert_eq!(guard.uploader().count(), 1);
}

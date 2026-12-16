//! Assinatura e verificação `ML-DSA-65` (FIPS 204) com fixação obrigatória de chave pública.

use crate::protocol::{
    DaemonReceiptSigner, EvidentialError, EvidentialReceipt, FIPS204_RECEIPT_CONTEXT,
};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};

/// Decodifica uma seed de 32 bytes em hexadecimal e deriva o par `ML-DSA-65`.
pub fn keygen_ml_dsa_65_from_seed_hex(
    seed_hex: &str,
) -> Result<(ml_dsa_65::PublicKey, ml_dsa_65::PrivateKey), EvidentialError> {
    let bytes = hex::decode(seed_hex.trim())
        .map_err(|e| EvidentialError::InvalidMlDsaKey(format!("seed hexadecimal inválida: {e}")))?;
    let seed: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
        EvidentialError::InvalidMlDsaKey(format!(
            "tamanho inválido de seed ML-DSA-65: esperado 32 bytes, obtido {}",
            v.len()
        ))
    })?;
    if seed == [0u8; 32] {
        return Err(EvidentialError::InvalidMlDsaKey(
            "seed ML-DSA-65 totalmente zerada é proibida em modo fail-closed".into(),
        ));
    }
    Ok(ml_dsa_65::KG::keygen_from_seed(&seed))
}

/// Decodifica e valida uma chave pública `ML-DSA-65` em hexadecimal.
pub fn parse_ml_dsa_65_public_key_hex(
    pk_hex: &str,
) -> Result<ml_dsa_65::PublicKey, EvidentialError> {
    let bytes = hex::decode(pk_hex.trim()).map_err(|e| {
        EvidentialError::InvalidMlDsaKey(format!("chave pública hexadecimal inválida: {e}"))
    })?;
    let pk_arr: [u8; ml_dsa_65::PK_LEN] = bytes.try_into().map_err(|v: Vec<u8>| {
        EvidentialError::InvalidMlDsaKey(format!(
            "tamanho inválido de chave pública ML-DSA-65: esperado {} bytes, obtido {}",
            ml_dsa_65::PK_LEN,
            v.len()
        ))
    })?;
    if pk_arr.iter().all(|&b| b == 0) {
        return Err(EvidentialError::InvalidMlDsaKey(
            "chave pública ML-DSA-65 zerada é proibida".into(),
        ));
    }
    ml_dsa_65::PublicKey::try_from_bytes(pk_arr).map_err(|e| {
        EvidentialError::InvalidMlDsaKey(format!("chave pública ML-DSA-65 malformada: {e}"))
    })
}

/// Verifica assinatura `ML-DSA-65` (FIPS 204) contra chave pública fixada e contexto não vazio.
pub fn verify_ml_dsa_65_with_pinned_key(
    pinned_pk: &ml_dsa_65::PublicKey,
    pinned_pk_hex: &str,
    claimed_pk_hex: &str,
    message: &[u8],
    expected_context: &[u8],
    claimed_context_hex: &str,
    signature_hex: &str,
) -> Result<(), EvidentialError> {
    if expected_context.is_empty() {
        return Err(EvidentialError::InvalidSignature(
            "contexto FIPS 204 vazio é proibido".into(),
        ));
    }
    if !claimed_pk_hex
        .trim()
        .eq_ignore_ascii_case(pinned_pk_hex.trim())
    {
        return Err(EvidentialError::UntrustedSigningKey);
    }
    let claimed_ctx = hex::decode(claimed_context_hex.trim()).map_err(|e| {
        EvidentialError::InvalidSignature(format!("contexto FIPS 204 hexadecimal inválido: {e}"))
    })?;
    if claimed_ctx.as_slice() != expected_context {
        return Err(EvidentialError::InvalidSignature(
            "contexto FIPS 204 divergente do esperado".into(),
        ));
    }
    let sig_bytes = hex::decode(signature_hex.trim()).map_err(|e| {
        EvidentialError::InvalidSignature(format!("assinatura hexadecimal inválida: {e}"))
    })?;
    let sig_arr: [u8; ml_dsa_65::SIG_LEN] = sig_bytes.try_into().map_err(|v: Vec<u8>| {
        EvidentialError::InvalidSignature(format!(
            "tamanho inválido de assinatura ML-DSA-65: esperado {} bytes, obtido {}",
            ml_dsa_65::SIG_LEN,
            v.len()
        ))
    })?;
    if !pinned_pk.verify(message, &sig_arr, expected_context) {
        return Err(EvidentialError::InvalidSignature(
            "assinatura ML-DSA-65 rejeitada pela chave pública fixada".into(),
        ));
    }
    Ok(())
}

/// Signatário `ML-DSA-65` (FIPS 204) do `arkhe-evidential-daemon`.
pub struct MlDsa65DaemonSigner {
    public_key_hex: String,
    private_key: ml_dsa_65::PrivateKey,
}

impl MlDsa65DaemonSigner {
    pub fn from_seed_hex(seed_hex: &str) -> Result<Self, EvidentialError> {
        let (pk, sk) = keygen_ml_dsa_65_from_seed_hex(seed_hex)?;
        Ok(Self {
            public_key_hex: hex::encode(pk.into_bytes()),
            private_key: sk,
        })
    }

    /// Constrói o signatário e exige correspondência exata com `--pinned-public-key-hex`.
    pub fn from_seed_hex_with_pinned_pk(
        seed_hex: &str,
        pinned_pk_hex: &str,
    ) -> Result<Self, EvidentialError> {
        let _ = parse_ml_dsa_65_public_key_hex(pinned_pk_hex)?;
        let signer = Self::from_seed_hex(seed_hex)?;
        if signer.public_key_hex != pinned_pk_hex.trim().to_ascii_lowercase() {
            return Err(EvidentialError::UntrustedSigningKey);
        }
        Ok(signer)
    }

    /// Assina uma mensagem arbitrária sob um contexto FIPS 204 não vazio.
    pub fn sign_raw_with_context(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<String, EvidentialError> {
        if context.is_empty() {
            return Err(EvidentialError::InvalidSignature(
                "contexto FIPS 204 vazio é proibido".into(),
            ));
        }
        let sig = self
            .private_key
            .try_sign_with_seed(&[0u8; 32], message, context)
            .map_err(|e| EvidentialError::InvalidSignature(format!("falha ao assinar: {e}")))?;
        Ok(hex::encode(sig))
    }
}

impl DaemonReceiptSigner for MlDsa65DaemonSigner {
    fn public_key_hex(&self) -> String {
        self.public_key_hex.clone()
    }

    fn sign_receipt(
        &self,
        record_hash_hex: &str,
        mmr_root_hex: &str,
        mmr_leaf_count: u64,
        wal_sequence: u64,
        anchor_id: &str,
        anchor_proof_digest_hex: &str,
    ) -> Result<EvidentialReceipt, EvidentialError> {
        let payload = EvidentialReceipt::canonical_signing_payload(
            record_hash_hex,
            mmr_root_hex,
            mmr_leaf_count,
            wal_sequence,
            anchor_id,
            anchor_proof_digest_hex,
        );
        let signature_hex = self.sign_raw_with_context(&payload, FIPS204_RECEIPT_CONTEXT)?;
        Ok(EvidentialReceipt {
            record_hash_hex: record_hash_hex.to_string(),
            mmr_root_hex: mmr_root_hex.to_string(),
            mmr_leaf_count,
            wal_sequence,
            anchor_id: anchor_id.to_string(),
            anchor_proof_digest_hex: anchor_proof_digest_hex.to_string(),
            signer_public_key_hex: self.public_key_hex.clone(),
            fips204_context_hex: hex::encode(FIPS204_RECEIPT_CONTEXT),
            signature_hex,
        })
    }
}

/// Verificador de recibos do cliente com chave pública `ML-DSA-65` obrigatoriamente fixada.
#[derive(Clone)]
pub struct PinnedMlDsa65Verifier {
    pinned_pk: ml_dsa_65::PublicKey,
    pinned_pk_hex: String,
}

impl PinnedMlDsa65Verifier {
    pub fn from_public_key_hex(pk_hex: &str) -> Result<Self, EvidentialError> {
        let pinned_pk = parse_ml_dsa_65_public_key_hex(pk_hex)?;
        Ok(Self {
            pinned_pk,
            pinned_pk_hex: pk_hex.trim().to_ascii_lowercase(),
        })
    }

    pub fn verify_receipt(&self, receipt: &EvidentialReceipt) -> Result<(), EvidentialError> {
        let payload = EvidentialReceipt::canonical_signing_payload(
            &receipt.record_hash_hex,
            &receipt.mmr_root_hex,
            receipt.mmr_leaf_count,
            receipt.wal_sequence,
            &receipt.anchor_id,
            &receipt.anchor_proof_digest_hex,
        );
        verify_ml_dsa_65_with_pinned_key(
            &self.pinned_pk,
            &self.pinned_pk_hex,
            &receipt.signer_public_key_hex,
            &payload,
            FIPS204_RECEIPT_CONTEXT,
            &receipt.fips204_context_hex,
            &receipt.signature_hex,
        )
    }
}

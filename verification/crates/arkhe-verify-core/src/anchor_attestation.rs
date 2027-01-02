//! Envelope canônico `AnchorAttestation` para verificação offline de ancoragem
//! cross-chain (Bitcoin, Ethereum e Solana) com prova de carimbo de tempo
//! (RFC 3161 CMS ou Sigstore Rekor) e quórum k-of-n de testemunhas Ed25519.

use crate::release_keyset::{admit_with_domain, message_with_domain, DelegateSignature};
use crate::rfc3161::verify_rfc3161_cms_token;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Domínio canônico para assinatura de testemunhas sobre `AnchorAttestation`.
pub const ANCHOR_ATTESTATION_DOMAIN: &[u8] = b"AKG:ANCHOR:ATTESTATION:v1\0";
/// Domínio canônico para cálculo do `messageImprint` SHA-256 submetido à TSA/Rekor.
pub const ANCHOR_TIMESTAMP_IMPRINT_DOMAIN: &[u8] = b"AKG:ANCHOR:TS:v1\0";
/// Domínio canônico para resumo da prova de carimbo de tempo dentro do envelope.
pub const ANCHOR_TIMESTAMP_PROOF_DOMAIN: &[u8] = b"AKG:ANCHOR:TSPROOF:v1\0";
/// Domínio canônico para o resumo final persistível de uma `AnchorAttestation`.
pub const ANCHOR_ATTESTATION_DIGEST_DOMAIN: &[u8] = b"AKG:ANCHOR:DIGEST:v1\0";
/// Versão canônica do envelope `AnchorAttestation`.
pub const ANCHOR_ATTESTATION_VERSION: u32 = 1;

/// Rede alvo suportada pelo gateway unificado de ancoragem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AnchorChain {
    Bitcoin,
    Ethereum,
    Solana,
}

impl AnchorChain {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bitcoin => "bitcoin",
            Self::Ethereum => "ethereum",
            Self::Solana => "solana",
        }
    }
}

/// Prova externa de carimbo de tempo vinculada ao `timestamp_imprint` da ancoragem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AnchorTimestampProof {
    /// Token RFC 3161 CMS (`SignedData`) verificado offline contra raízes X.509 fixadas.
    Rfc3161Cms {
        tsa_id: String,
        token_der_hex: String,
        gen_time: u64,
        message_imprint_hex: String,
    },
    /// Prova de inclusão em log de transparência Sigstore Rekor.
    Rekor {
        log_id: String,
        log_index: u64,
        integrated_time: u64,
        inclusion_proof_digest_hex: String,
        bundle_digest_hex: String,
    },
}

impl AnchorTimestampProof {
    /// Carimbo de tempo (segundos Unix) atestado pela autoridade externa.
    pub const fn attested_time(&self) -> u64 {
        match self {
            Self::Rfc3161Cms { gen_time, .. } => *gen_time,
            Self::Rekor {
                integrated_time, ..
            } => *integrated_time,
        }
    }

    /// Resumo canônico BLAKE3 de 32 bytes da prova de carimbo de tempo.
    pub fn proof_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(ANCHOR_TIMESTAMP_PROOF_DOMAIN);
        match self {
            Self::Rfc3161Cms {
                tsa_id,
                token_der_hex,
                gen_time,
                message_imprint_hex,
            } => {
                hasher.update(b"rfc3161_cms\0");
                hasher.update(tsa_id.as_bytes());
                hasher.update(b"\0");
                hasher.update(&gen_time.to_be_bytes());
                hasher.update(message_imprint_hex.as_bytes());
                hasher.update(b"\0");
                hasher.update(token_der_hex.as_bytes());
            }
            Self::Rekor {
                log_id,
                log_index,
                integrated_time,
                inclusion_proof_digest_hex,
                bundle_digest_hex,
            } => {
                hasher.update(b"rekor\0");
                hasher.update(log_id.as_bytes());
                hasher.update(b"\0");
                hasher.update(&log_index.to_be_bytes());
                hasher.update(&integrated_time.to_be_bytes());
                hasher.update(inclusion_proof_digest_hex.as_bytes());
                hasher.update(b"\0");
                hasher.update(bundle_digest_hex.as_bytes());
            }
        }
        *hasher.finalize().as_bytes()
    }
}

/// Coassinatura Ed25519 de uma testemunha independente.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorWitnessSignature {
    pub public_key_hex: String,
    pub signature_hex: String,
}

/// Política offline de confiança para validação de `AnchorAttestation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorTrustPolicy {
    /// Chaves públicas Ed25519 fixadas das testemunhas independentes.
    pub witness_public_keys: Vec<[u8; 32]>,
    /// Limiar mínimo `k` de coassinaturas distintas (`k >= 2`).
    pub witness_threshold: usize,
    /// Certificados raiz X.509 DER (hex) fixados para verificação RFC 3161 CMS.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_tsa_root_certs_der_hex: Vec<String>,
    /// Permite aceitar provas Sigstore Rekor quando configuradas explicitamente.
    #[serde(default)]
    pub allow_rekor: bool,
}

/// Envelope canônico emitido pelo `arkhe-anchor-gateway` e verificado offline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorAttestation {
    pub version: u32,
    pub chain: AnchorChain,
    pub chain_id: String,
    pub tx_id: String,
    pub finalized_block_hash: String,
    pub finalized_block_height: u64,
    pub state_root_or_proof_digest: String,
    pub payload_digest: String,
    pub timestamp_proof: AnchorTimestampProof,
    pub witness_signatures: Vec<AnchorWitnessSignature>,
}

/// Resultado verificado offline de uma `AnchorAttestation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAnchorAttestation {
    pub signing_digest: [u8; 32],
    pub attestation_digest: [u8; 32],
    pub verified_witnesses: usize,
    pub attested_time: u64,
}

/// Erro fail-closed na validação offline de `AnchorAttestation`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AnchorAttestationError {
    #[error("unsupported attestation version: {0}")]
    UnsupportedVersion(u32),
    #[error("invalid attestation field: {0}")]
    InvalidField(&'static str),
    #[error("invalid timestamp proof: {0}")]
    TimestampProof(String),
    #[error("witness quorum rejected: {0}")]
    WitnessQuorum(&'static str),
}

#[derive(Serialize)]
struct AnchorFactsPreimage<'a> {
    v: u32,
    chain: &'a str,
    chain_id: &'a str,
    tx_id: &'a str,
    finalized_block_hash: &'a str,
    finalized_block_height: u64,
    state_root_or_proof_digest: &'a str,
    payload_digest: &'a str,
}

#[derive(Serialize)]
struct AnchorSigningPreimage<'a> {
    v: u32,
    chain: &'a str,
    chain_id: &'a str,
    tx_id: &'a str,
    finalized_block_hash: &'a str,
    finalized_block_height: u64,
    state_root_or_proof_digest: &'a str,
    payload_digest: &'a str,
    timestamp_digest: String,
}

fn decode_hex_32(input: &str, field: &'static str) -> Result<[u8; 32], AnchorAttestationError> {
    if input.len() != 64 {
        return Err(AnchorAttestationError::InvalidField(field));
    }
    let bytes = crate::decode_strict_lower_hex(input)
        .map_err(|_| AnchorAttestationError::InvalidField(field))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| AnchorAttestationError::InvalidField(field))?;
    if arr == [0u8; 32] {
        return Err(AnchorAttestationError::InvalidField(field));
    }
    Ok(arr)
}

impl AnchorAttestation {
    /// Valida campos estruturais antes de computar resumos ou verificar assinaturas.
    pub fn validate_fields(&self) -> Result<(), AnchorAttestationError> {
        if self.version != ANCHOR_ATTESTATION_VERSION {
            return Err(AnchorAttestationError::UnsupportedVersion(self.version));
        }
        if self.chain_id.trim().is_empty() {
            return Err(AnchorAttestationError::InvalidField("chain_id"));
        }
        if self.tx_id.trim().is_empty() {
            return Err(AnchorAttestationError::InvalidField("tx_id"));
        }
        if self.finalized_block_hash.trim().is_empty() {
            return Err(AnchorAttestationError::InvalidField("finalized_block_hash"));
        }
        if self.finalized_block_height == 0 {
            return Err(AnchorAttestationError::InvalidField(
                "finalized_block_height",
            ));
        }
        decode_hex_32(
            &self.state_root_or_proof_digest,
            "state_root_or_proof_digest",
        )?;
        decode_hex_32(&self.payload_digest, "payload_digest")?;
        Ok(())
    }

    /// Calcula o `messageImprint` SHA-256 de 32 bytes vinculado aos fatos da ancoragem.
    pub fn timestamp_imprint(&self) -> [u8; 32] {
        let facts = AnchorFactsPreimage {
            v: self.version,
            chain: self.chain.as_str(),
            chain_id: &self.chain_id,
            tx_id: &self.tx_id,
            finalized_block_hash: &self.finalized_block_hash,
            finalized_block_height: self.finalized_block_height,
            state_root_or_proof_digest: &self.state_root_or_proof_digest,
            payload_digest: &self.payload_digest,
        };
        let encoded = serde_json::to_vec(&facts).expect("canonical facts serialization");
        let mut hasher = Sha256::new();
        hasher.update(ANCHOR_TIMESTAMP_IMPRINT_DOMAIN);
        hasher.update(&encoded);
        hasher.finalize().into()
    }

    /// Calcula o resumo canônico BLAKE3 de 32 bytes assinado pelas testemunhas.
    pub fn signing_digest(&self) -> [u8; 32] {
        let preimage = AnchorSigningPreimage {
            v: self.version,
            chain: self.chain.as_str(),
            chain_id: &self.chain_id,
            tx_id: &self.tx_id,
            finalized_block_hash: &self.finalized_block_hash,
            finalized_block_height: self.finalized_block_height,
            state_root_or_proof_digest: &self.state_root_or_proof_digest,
            payload_digest: &self.payload_digest,
            timestamp_digest: hex::encode(self.timestamp_proof.proof_digest()),
        };
        let encoded = serde_json::to_vec(&preimage).expect("canonical signing serialization");
        let mut hasher = blake3::Hasher::new();
        hasher.update(ANCHOR_ATTESTATION_DOMAIN);
        hasher.update(&encoded);
        *hasher.finalize().as_bytes()
    }

    /// Bytes exatos assinados por cada testemunha Ed25519 (compatível com `release_keyset`).
    pub fn witness_signing_message(&self) -> Vec<u8> {
        message_with_domain(ANCHOR_ATTESTATION_DOMAIN, &self.signing_digest())
    }

    /// Resumo determinístico BLAKE3 de 32 bytes de todo o envelope para persistência em snapshot.
    pub fn attestation_digest(&self) -> [u8; 32] {
        let signing = self.signing_digest();
        let mut sorted: Vec<(&str, &str)> = self
            .witness_signatures
            .iter()
            .map(|w| (w.public_key_hex.as_str(), w.signature_hex.as_str()))
            .collect();
        sorted.sort_unstable();
        let mut hasher = blake3::Hasher::new();
        hasher.update(ANCHOR_ATTESTATION_DIGEST_DOMAIN);
        hasher.update(&signing);
        for (pk, sig) in sorted {
            hasher.update(pk.as_bytes());
            hasher.update(b":");
            hasher.update(sig.as_bytes());
            hasher.update(b"\0");
        }
        *hasher.finalize().as_bytes()
    }

    /// Verifica a `AnchorAttestation` completamente offline contra a política de confiança.
    pub fn verify(
        &self,
        policy: &AnchorTrustPolicy,
    ) -> Result<VerifiedAnchorAttestation, AnchorAttestationError> {
        self.validate_fields()?;

        let expected_imprint = self.timestamp_imprint();
        match &self.timestamp_proof {
            AnchorTimestampProof::Rfc3161Cms {
                tsa_id,
                token_der_hex,
                gen_time,
                message_imprint_hex,
            } => {
                if tsa_id.trim().is_empty() {
                    return Err(AnchorAttestationError::TimestampProof(
                        "tsa_id must not be empty".into(),
                    ));
                }
                if policy.pinned_tsa_root_certs_der_hex.is_empty() {
                    return Err(AnchorAttestationError::TimestampProof(
                        "pinned TSA root X.509 certificates required".into(),
                    ));
                }
                if *message_imprint_hex != hex::encode(expected_imprint) {
                    return Err(AnchorAttestationError::TimestampProof(
                        "RFC 3161 message_imprint_hex mismatch".into(),
                    ));
                }
                let token_der = hex::decode(token_der_hex).map_err(|_| {
                    AnchorAttestationError::TimestampProof("invalid RFC 3161 CMS DER hex".into())
                })?;
                let mut pinned_roots =
                    Vec::with_capacity(policy.pinned_tsa_root_certs_der_hex.len());
                for root_hex in &policy.pinned_tsa_root_certs_der_hex {
                    let der = hex::decode(root_hex).map_err(|_| {
                        AnchorAttestationError::TimestampProof(
                            "invalid pinned TSA root cert DER hex".into(),
                        )
                    })?;
                    pinned_roots.push(der);
                }
                let verified =
                    verify_rfc3161_cms_token(&token_der, &expected_imprint, &pinned_roots)
                        .map_err(AnchorAttestationError::TimestampProof)?;
                if verified.gen_time != *gen_time {
                    return Err(AnchorAttestationError::TimestampProof(
                        "RFC 3161 CMS genTime does not match declared gen_time".into(),
                    ));
                }
            }
            AnchorTimestampProof::Rekor {
                log_id,
                integrated_time,
                inclusion_proof_digest_hex,
                bundle_digest_hex,
                ..
            } => {
                if !policy.allow_rekor {
                    return Err(AnchorAttestationError::TimestampProof(
                        "Rekor timestamp proof rejected by policy".into(),
                    ));
                }
                if log_id.trim().is_empty() || *integrated_time == 0 {
                    return Err(AnchorAttestationError::TimestampProof(
                        "invalid Rekor metadata".into(),
                    ));
                }
                decode_hex_32(inclusion_proof_digest_hex, "inclusion_proof_digest_hex")?;
                decode_hex_32(bundle_digest_hex, "bundle_digest_hex")?;
            }
        }

        let signing_digest = self.signing_digest();
        let mut delegates = Vec::with_capacity(self.witness_signatures.len());
        for witness in &self.witness_signatures {
            let pk_bytes = crate::decode_strict_lower_hex(&witness.public_key_hex)
                .map_err(|_| AnchorAttestationError::WitnessQuorum("signature"))?;
            let public_key: [u8; 32] = pk_bytes
                .try_into()
                .map_err(|_| AnchorAttestationError::WitnessQuorum("signature"))?;
            let sig_bytes = crate::decode_strict_lower_hex(&witness.signature_hex)
                .map_err(|_| AnchorAttestationError::WitnessQuorum("signature"))?;
            let signature: [u8; 64] = sig_bytes
                .try_into()
                .map_err(|_| AnchorAttestationError::WitnessQuorum("signature"))?;
            delegates.push(DelegateSignature {
                public_key,
                signature,
            });
        }

        let verified_witnesses = admit_with_domain(
            ANCHOR_ATTESTATION_DOMAIN,
            &signing_digest,
            &policy.witness_public_keys,
            policy.witness_threshold,
            &delegates,
        )
        .map_err(AnchorAttestationError::WitnessQuorum)?;

        Ok(VerifiedAnchorAttestation {
            signing_digest,
            attestation_digest: self.attestation_digest(),
            verified_witnesses,
            attested_time: self.timestamp_proof.attested_time(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rfc3161::{build_p256_tsa_chain_from_seeds, build_rfc3161_cms_token_from_seed};
    use ed25519_dalek::{Signer, SigningKey};

    fn sample_attestation_and_policy() -> (AnchorAttestation, AnchorTrustPolicy, [SigningKey; 3]) {
        let w1 = SigningKey::from_bytes(&[11u8; 32]);
        let w2 = SigningKey::from_bytes(&[22u8; 32]);
        let w3 = SigningKey::from_bytes(&[33u8; 32]);

        let gen_time = 1_760_000_000u64;
        let (root_der, leaf_der) = build_p256_tsa_chain_from_seeds(
            &[1u8; 32],
            &[2u8; 32],
            gen_time - 3600,
            gen_time + 3600,
        )
        .expect("test TSA chain");

        let mut att = AnchorAttestation {
            version: ANCHOR_ATTESTATION_VERSION,
            chain: AnchorChain::Ethereum,
            chain_id: "eip155:1".into(),
            tx_id: format!("0x{}", "aa".repeat(32)),
            finalized_block_hash: format!("0x{}", "bb".repeat(32)),
            finalized_block_height: 21_000_000,
            state_root_or_proof_digest: "cc".repeat(32),
            payload_digest: "dd".repeat(32),
            timestamp_proof: AnchorTimestampProof::Rfc3161Cms {
                tsa_id: "arkhe-tsa-1".into(),
                token_der_hex: String::new(),
                gen_time,
                message_imprint_hex: String::new(),
            },
            witness_signatures: Vec::new(),
        };

        let imprint = att.timestamp_imprint();
        let token_der = build_rfc3161_cms_token_from_seed(
            &imprint,
            42,
            gen_time,
            &[2u8; 32],
            &[leaf_der, root_der.clone()],
        )
        .expect("test CMS token");
        att.timestamp_proof = AnchorTimestampProof::Rfc3161Cms {
            tsa_id: "arkhe-tsa-1".into(),
            token_der_hex: hex::encode(&token_der),
            gen_time,
            message_imprint_hex: hex::encode(imprint),
        };

        let msg = att.witness_signing_message();
        att.witness_signatures = vec![
            AnchorWitnessSignature {
                public_key_hex: hex::encode(w1.verifying_key().to_bytes()),
                signature_hex: hex::encode(w1.sign(&msg).to_bytes()),
            },
            AnchorWitnessSignature {
                public_key_hex: hex::encode(w2.verifying_key().to_bytes()),
                signature_hex: hex::encode(w2.sign(&msg).to_bytes()),
            },
        ];

        let policy = AnchorTrustPolicy {
            witness_public_keys: vec![
                w1.verifying_key().to_bytes(),
                w2.verifying_key().to_bytes(),
                w3.verifying_key().to_bytes(),
            ],
            witness_threshold: 2,
            pinned_tsa_root_certs_der_hex: vec![hex::encode(root_der)],
            allow_rekor: false,
        };

        (att, policy, [w1, w2, w3])
    }

    #[test]
    fn valid_k_of_n_attestation_with_rfc3161_cms_verifies_offline() {
        let (att, policy, _) = sample_attestation_and_policy();
        let verified = att.verify(&policy).expect("valid attestation");
        assert_eq!(verified.verified_witnesses, 2);
        assert_eq!(verified.attested_time, 1_760_000_000);
        assert_eq!(verified.attestation_digest, att.attestation_digest());
    }

    #[test]
    fn rejects_below_threshold_or_tampered_attestation() {
        let (mut att, policy, _) = sample_attestation_and_policy();
        att.witness_signatures.pop();
        assert!(matches!(
            att.verify(&policy),
            Err(AnchorAttestationError::WitnessQuorum("threshold"))
        ));

        let (mut tampered, policy, _) = sample_attestation_and_policy();
        tampered.finalized_block_height += 1;
        assert!(matches!(
            tampered.verify(&policy),
            Err(AnchorAttestationError::TimestampProof(_))
        ));
    }

    #[test]
    fn rejects_unpinned_tsa_root_and_disallowed_rekor() {
        let (att, mut policy, [w1, w2, _]) = sample_attestation_and_policy();
        policy.pinned_tsa_root_certs_der_hex.clear();
        assert!(matches!(
            att.verify(&policy),
            Err(AnchorAttestationError::TimestampProof(_))
        ));

        let mut rekor_att = att;
        rekor_att.timestamp_proof = AnchorTimestampProof::Rekor {
            log_id: "rekor.sigstore.dev".into(),
            log_index: 99,
            integrated_time: 1_760_000_001,
            inclusion_proof_digest_hex: "11".repeat(32),
            bundle_digest_hex: "22".repeat(32),
        };
        let msg = rekor_att.witness_signing_message();
        rekor_att.witness_signatures = vec![
            AnchorWitnessSignature {
                public_key_hex: hex::encode(w1.verifying_key().to_bytes()),
                signature_hex: hex::encode(w1.sign(&msg).to_bytes()),
            },
            AnchorWitnessSignature {
                public_key_hex: hex::encode(w2.verifying_key().to_bytes()),
                signature_hex: hex::encode(w2.sign(&msg).to_bytes()),
            },
        ];
        assert!(matches!(
            rekor_att.verify(&policy),
            Err(AnchorAttestationError::TimestampProof(_))
        ));

        policy.allow_rekor = true;
        let ok = rekor_att.verify(&policy).expect("rekor allowed");
        assert_eq!(ok.verified_witnesses, 2);
    }

    #[test]
    fn rejects_non_canonical_hex_in_witnesses_and_digest_fields() {
        let (base_att, policy, _) = sample_attestation_and_policy();
        let canonical_digest = base_att
            .verify(&policy)
            .expect("atestação canônica deve verificar")
            .attestation_digest;

        // Maiúsculas em public_key_hex ou signature_hex causariam maleabilidade em attestation_digest.
        let mut upper_pk = base_att.clone();
        upper_pk.witness_signatures[0].public_key_hex =
            upper_pk.witness_signatures[0].public_key_hex.to_uppercase();
        assert_ne!(upper_pk.attestation_digest(), canonical_digest);
        assert!(matches!(
            upper_pk.verify(&policy),
            Err(AnchorAttestationError::WitnessQuorum("signature"))
        ));

        let mut upper_sig = base_att.clone();
        upper_sig.witness_signatures[0].signature_hex =
            upper_sig.witness_signatures[0].signature_hex.to_uppercase();
        assert_ne!(upper_sig.attestation_digest(), canonical_digest);
        assert!(matches!(
            upper_sig.verify(&policy),
            Err(AnchorAttestationError::WitnessQuorum("signature"))
        ));

        // Prefixo 0x e whitespace em public_key_hex / signature_hex.
        let mut prefixed_pk = base_att.clone();
        prefixed_pk.witness_signatures[0].public_key_hex =
            format!("0x{}", prefixed_pk.witness_signatures[0].public_key_hex);
        assert!(matches!(
            prefixed_pk.verify(&policy),
            Err(AnchorAttestationError::WitnessQuorum("signature"))
        ));

        let mut ws_sig = base_att.clone();
        ws_sig.witness_signatures[0].signature_hex =
            format!(" {} ", ws_sig.witness_signatures[0].signature_hex);
        assert!(matches!(
            ws_sig.verify(&policy),
            Err(AnchorAttestationError::WitnessQuorum("signature"))
        ));

        // Maiúsculas, prefixo 0x e whitespace em state_root_or_proof_digest e payload_digest.
        for bad_digest in [
            "CC".repeat(32),
            format!("0x{}", "cc".repeat(32)),
            format!(" {} ", "cc".repeat(32)),
        ] {
            let mut bad_state_root = base_att.clone();
            bad_state_root.state_root_or_proof_digest = bad_digest.clone();
            assert!(matches!(
                bad_state_root.verify(&policy),
                Err(AnchorAttestationError::InvalidField(
                    "state_root_or_proof_digest"
                ))
            ));

            let mut bad_payload = base_att.clone();
            bad_payload.payload_digest = bad_digest;
            assert!(matches!(
                bad_payload.verify(&policy),
                Err(AnchorAttestationError::InvalidField("payload_digest"))
            ));
        }
    }
}

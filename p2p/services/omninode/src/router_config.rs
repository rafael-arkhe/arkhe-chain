//! Configuração declarativa fail-closed do [`SemanticInferenceRouter`] do `omninode-service`.
//!
//! Carrega um manifesto JSON com chaves públicas ML-DSA-65 confiáveis para recibos AFiR
//! (`trusted_afir_keys_hex`) e política opcional de proteção contra replay (`replay_policy`,
//! cujo padrão seguro é [`ReplayPolicy::default()`]).

use std::path::{Path, PathBuf};

use arkhe_afir::ReplayPolicy;
use arkhe_crypto::{MlDsa65PublicKey, MLDSA65_PUBLIC_KEY_LEN};
use arkhe_inference_router::SemanticInferenceRouter;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Tamanho máximo aceito para o manifesto JSON de configuração do roteador (1 MiB).
pub const MAX_ROUTER_CONFIG_BYTES: usize = 1024 * 1024;

/// Erros fail-closed ao carregar ou validar o manifesto de configuração do roteador.
#[derive(Debug, Error)]
pub enum RouterConfigError {
    #[error("falha de E/S ao ler configuração do roteador em '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(
        "arquivo de configuração do roteador '{path}' excede o limite máximo de {max_bytes} bytes"
    )]
    FileTooLarge { path: PathBuf, max_bytes: usize },
    #[error("falha ao decodificar manifesto JSON de configuração do roteador: {0}")]
    Decode(String),
    #[error("chave AFiR confiável inválida no índice {index} (hex malformado): {reason}")]
    InvalidAfirKeyHex { index: usize, reason: String },
    #[error(
        "chave AFiR confiável no índice {index} possui comprimento inválido: esperado {expected} bytes (ML-DSA-65), obtido {actual} bytes"
    )]
    InvalidAfirKeyLength {
        index: usize,
        expected: usize,
        actual: usize,
    },
    #[error("política de replay inválida na configuração do roteador: {0}")]
    InvalidReplayPolicy(String),
}

/// Representação JSON do manifesto carregado por `OMNINODE_ROUTER_CONFIG_PATH`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RouterConfigManifest {
    trusted_afir_keys_hex: Vec<String>,
    #[serde(default)]
    replay_policy: Option<ReplayPolicy>,
}

/// Configuração validada e fail-closed para construir [`SemanticInferenceRouter`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmniNodeRouterConfig {
    trusted_afir_keys: Vec<MlDsa65PublicKey>,
    replay_policy: ReplayPolicy,
}

impl OmniNodeRouterConfig {
    /// Carrega e valida um manifesto JSON de configuração do roteador a partir de `path`.
    pub fn from_file(path: &Path) -> Result<Self, RouterConfigError> {
        let metadata = std::fs::metadata(path).map_err(|source| RouterConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if metadata.len() as usize > MAX_ROUTER_CONFIG_BYTES {
            return Err(RouterConfigError::FileTooLarge {
                path: path.to_path_buf(),
                max_bytes: MAX_ROUTER_CONFIG_BYTES,
            });
        }
        let bytes = std::fs::read(path).map_err(|source| RouterConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_json_bytes(&bytes)
    }

    /// Decodifica e valida um manifesto JSON de configuração do roteador a partir de bytes.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, RouterConfigError> {
        if bytes.is_empty() {
            return Err(RouterConfigError::Decode(
                "arquivo de configuração do roteador vazio".to_string(),
            ));
        }
        if bytes.len() > MAX_ROUTER_CONFIG_BYTES {
            return Err(RouterConfigError::Decode(format!(
                "manifesto excede o limite máximo de {MAX_ROUTER_CONFIG_BYTES} bytes"
            )));
        }

        let manifest: RouterConfigManifest = arkhe_core::from_strict_json_slice(bytes)
            .map_err(|err| RouterConfigError::Decode(err.to_string()))?;

        let mut trusted_afir_keys = Vec::with_capacity(manifest.trusted_afir_keys_hex.len());
        for (index, raw_hex) in manifest.trusted_afir_keys_hex.iter().enumerate() {
            let trimmed = raw_hex.trim();
            let key_bytes =
                hex::decode(trimmed).map_err(|err| RouterConfigError::InvalidAfirKeyHex {
                    index,
                    reason: err.to_string(),
                })?;
            if key_bytes.len() != MLDSA65_PUBLIC_KEY_LEN {
                return Err(RouterConfigError::InvalidAfirKeyLength {
                    index,
                    expected: MLDSA65_PUBLIC_KEY_LEN,
                    actual: key_bytes.len(),
                });
            }
            trusted_afir_keys.push(MlDsa65PublicKey { key_bytes });
        }

        let replay_policy = manifest.replay_policy.unwrap_or_default();
        replay_policy
            .validate()
            .map_err(|err| RouterConfigError::InvalidReplayPolicy(err.to_string()))?;

        Ok(Self {
            trusted_afir_keys,
            replay_policy,
        })
    }

    /// Retorna as chaves públicas ML-DSA-65 confiáveis validadas.
    pub fn trusted_afir_keys(&self) -> &[MlDsa65PublicKey] {
        &self.trusted_afir_keys
    }

    /// Retorna a política de proteção contra replay validada.
    pub fn replay_policy(&self) -> &ReplayPolicy {
        &self.replay_policy
    }

    /// Constrói um [`SemanticInferenceRouter`] configurado com as chaves AFiR confiáveis e
    /// a política de proteção contra replay validadas.
    pub fn into_router(self) -> SemanticInferenceRouter {
        SemanticInferenceRouter::new()
            .with_trusted_afir_keys(self.trusted_afir_keys)
            .with_replay_policy(self.replay_policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_afir::AfirSigner;
    use arkhe_crypto::MlDsa65KeyPair;
    use arkhe_inference_router::AttestationProof;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_path(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("relógio do sistema válido")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "arkhe-omninode-router-config-{label}-{}-{nanos}.json",
            std::process::id()
        ))
    }

    #[test]
    fn from_file_validates_mldsa65_key_and_applies_default_replay_policy() {
        let signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let untrusted_signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let key_hex = hex::encode(&signer.public_key().key_bytes);

        let path = unique_temp_path("valid-default");
        let payload = serde_json::json!({
            "trusted_afir_keys_hex": [key_hex]
        });
        std::fs::write(&path, serde_json::to_vec(&payload).unwrap()).unwrap();

        let config =
            OmniNodeRouterConfig::from_file(&path).expect("configuração válida deve ser carregada");
        let _ = std::fs::remove_file(&path);

        assert_eq!(config.trusted_afir_keys().len(), 1);
        assert_eq!(config.trusted_afir_keys()[0], *signer.public_key());
        assert_eq!(config.replay_policy(), &ReplayPolicy::default());

        let router = config.into_router();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let in_d = arkhe_core::hash_blake3(b"router-config-in");
        let out_d = arkhe_core::hash_blake3(b"router-config-out");
        let root_0 = router.preview_next_root(in_d, out_d);

        let receipt = signer
            .issue_receipt(
                "sess-cfg-1",
                1,
                now_unix,
                [0x42; 16],
                "bafk2-model-cfg",
                in_d,
                out_d,
                root_0,
            )
            .expect("emitir recibo AFiR confiável");

        router
            .route_inference("sess-cfg-1", in_d, out_d, AttestationProof::Afir(receipt))
            .expect("recibo AFiR assinado por chave confiável deve ser roteado");
        assert_eq!(router.chain_len(), 1);

        // Reuso de nonce na mesma sessão deve falhar por replay mesmo com raiz atualizada.
        let root_1 = router.preview_next_root(in_d, out_d);
        let replay_receipt = signer
            .issue_receipt(
                "sess-cfg-1",
                2,
                now_unix,
                [0x42; 16],
                "bafk2-model-cfg",
                in_d,
                out_d,
                root_1,
            )
            .expect("emitir recibo com nonce repetido");
        let replay_err = router
            .route_inference(
                "sess-cfg-1",
                in_d,
                out_d,
                AttestationProof::Afir(replay_receipt),
            )
            .expect_err("nonce repetido deve ser rejeitado por ReplayPolicy");
        assert!(
            matches!(
                replay_err,
                arkhe_inference_router::RoutingError::AfirVerification(
                    arkhe_afir::verifier::VerificationError::ReplayedNonce { .. }
                )
            ),
            "esperado VerificationError::ReplayedNonce, obtido: {replay_err}"
        );

        // Chave não confiável deve falhar.
        let untrusted_receipt = untrusted_signer
            .issue_receipt(
                "sess-cfg-2",
                1,
                now_unix,
                [0x77; 16],
                "bafk2-model-cfg",
                in_d,
                out_d,
                root_1,
            )
            .expect("emitir recibo não confiável");
        assert!(router
            .route_inference(
                "sess-cfg-2",
                in_d,
                out_d,
                AttestationProof::Afir(untrusted_receipt),
            )
            .is_err());
        assert_eq!(router.chain_len(), 1);
    }

    #[test]
    fn from_json_bytes_accepts_explicit_replay_policy() {
        let kp = MlDsa65KeyPair::generate();
        let policy = ReplayPolicy::new(64, 32, 120, 15);
        let payload = serde_json::json!({
            "trusted_afir_keys_hex": [hex::encode(&kp.public.key_bytes)],
            "replay_policy": policy,
        });

        let config = OmniNodeRouterConfig::from_json_bytes(&serde_json::to_vec(&payload).unwrap())
            .expect("configuração com replay_policy explícita deve ser aceita");
        assert_eq!(config.replay_policy(), &policy);
    }

    #[test]
    fn from_json_bytes_rejects_invalid_hex_wrong_length_unknown_fields_and_invalid_policy() {
        let kp = MlDsa65KeyPair::generate();
        let valid_hex = hex::encode(&kp.public.key_bytes);

        // Hex inválido
        let bad_hex = serde_json::json!({ "trusted_afir_keys_hex": ["zzzz"] });
        assert!(matches!(
            OmniNodeRouterConfig::from_json_bytes(&serde_json::to_vec(&bad_hex).unwrap()),
            Err(RouterConfigError::InvalidAfirKeyHex { index: 0, .. })
        ));

        // Comprimento incorreto (32 bytes em vez de 1952 bytes ML-DSA-65)
        let short_key = serde_json::json!({ "trusted_afir_keys_hex": [hex::encode([0xabu8; 32])] });
        assert!(matches!(
            OmniNodeRouterConfig::from_json_bytes(&serde_json::to_vec(&short_key).unwrap()),
            Err(RouterConfigError::InvalidAfirKeyLength {
                index: 0,
                expected: MLDSA65_PUBLIC_KEY_LEN,
                actual: 32,
            })
        ));

        // Campo desconhecido (fail-closed)
        let unknown_field = serde_json::json!({
            "trusted_afir_keys_hex": [valid_hex],
            "unexpected_option": true
        });
        assert!(matches!(
            OmniNodeRouterConfig::from_json_bytes(&serde_json::to_vec(&unknown_field).unwrap()),
            Err(RouterConfigError::Decode(_))
        ));

        // Política de replay inválida (max_nonces_per_session == 0)
        let invalid_policy = serde_json::json!({
            "trusted_afir_keys_hex": [valid_hex],
            "replay_policy": {
                "max_nonces_per_session": 0,
                "max_sessions": 16,
                "max_past_skew_secs": 300,
                "max_future_skew_secs": 30
            }
        });
        assert!(matches!(
            OmniNodeRouterConfig::from_json_bytes(&serde_json::to_vec(&invalid_policy).unwrap()),
            Err(RouterConfigError::InvalidReplayPolicy(_))
        ));

        // Arquivo inexistente
        let missing_path = unique_temp_path("does-not-exist");
        assert!(matches!(
            OmniNodeRouterConfig::from_file(&missing_path),
            Err(RouterConfigError::Io { .. })
        ));
    }

    #[test]
    fn test_router_config_rejects_duplicate_keys() {
        let kp = MlDsa65KeyPair::generate();
        let valid_hex = hex::encode(&kp.public.key_bytes);
        let dup_json =
            format!(r#"{{"trusted_afir_keys_hex":["{valid_hex}"],"trusted_afir_keys_hex":[]}}"#);
        let err = OmniNodeRouterConfig::from_json_bytes(dup_json.as_bytes())
            .expect_err("OmniNodeRouterConfig::from_json_bytes deve rejeitar chaves duplicadas");
        assert!(
            matches!(err, RouterConfigError::Decode(ref msg) if msg.contains("chave JSON duplicada")),
            "esperado RouterConfigError::Decode por chave duplicada, obtido {err:?}"
        );
    }
}

//! Manifesto de bootstrap P2P fail-closed para o `hyperspace-node-service`.
//!
//! Carrega e valida estritamente peers, ACL de clientes autorizados (`SubmitterAcl`),
//! chaves confiáveis AFiR/MMR e política de confiança de gateway L4 (`GatewayTrustPolicy`)
//! a partir de um arquivo JSON apontado por `HYPERSPACE_BOOTSTRAP_CONFIG_PATH`.

use crate::consensus::PeerEndpoint;
use arkhe_crypto::{
    GatewayTrustPolicy, GatewayTrustRoot, MlDsa65PublicKey, MLDSA65_PUBLIC_KEY_LEN,
};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Nome padrão da variável de ambiente para o caminho do manifesto JSON de bootstrap P2P.
pub const BOOTSTRAP_CONFIG_PATH_ENV: &str = "HYPERSPACE_BOOTSTRAP_CONFIG_PATH";

/// Nome padrão da variável de ambiente para o caminho do manifesto JSON do comitê Mysticeti.
pub const COMMITTEE_PATH_ENV: &str = "HYPERSPACE_COMMITTEE_PATH";

/// Erros tipados da carga e validação fail-closed do manifesto de bootstrap P2P.
#[derive(Debug, Error)]
pub enum BootstrapConfigError {
    #[error("erro de I/O ao ler manifesto de bootstrap '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("JSON inválido no manifesto de bootstrap: {0}")]
    InvalidJson(#[from] serde_json::Error),
    #[error("hexadecimal inválido no campo '{field}': {detail}")]
    InvalidHex { field: String, detail: String },
    #[error("tamanho inválido de chave em '{field}': esperado {expected} bytes, obtido {actual}")]
    InvalidKeyLength {
        field: String,
        expected: usize,
        actual: usize,
    },
    #[error("chave pública Ed25519 inválida no campo '{field}'")]
    InvalidEd25519PublicKey { field: String },
    #[error("endpoint de peer inválido em '{field}': {detail}")]
    InvalidPeerEndpoint { field: String, detail: String },
    #[error("política de confiança de gateway inválida: {0}")]
    InvalidGatewayPolicy(String),
    #[error("comitê inválido no campo '{field}': {detail}")]
    InvalidCommittee { field: String, detail: String },
}

/// Especificação serializável de um peer autenticado no manifesto JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapPeerSpec {
    pub node_id: String,
    pub addr: SocketAddr,
    pub pubkey_hex: String,
}

/// Especificação serializável de uma raiz de confiança de gateway L4 no manifesto JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapGatewayRootSpec {
    pub gateway_id: String,
    pub pqc_pubkey_hex: String,
    pub ed25519_pubkey_hex: String,
}

/// Especificação serializável da política de quórum de gateways L4 no manifesto JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapGatewayPolicySpec {
    pub trusted_gateways: Vec<BootstrapGatewayRootSpec>,
    pub required_quorum: usize,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBootstrapManifest {
    #[serde(default)]
    peers: Vec<BootstrapPeerSpec>,
    #[serde(default)]
    allowed_clients: Vec<String>,
    #[serde(default)]
    trusted_afir_keys: Vec<String>,
    #[serde(default)]
    trusted_mmr_pqc_keys: Vec<String>,
    #[serde(default)]
    trusted_mmr_ed25519_keys: Vec<String>,
    #[serde(default)]
    gateway_policy: Option<BootstrapGatewayPolicySpec>,
}

/// Configuração validada de bootstrap P2P aplicada ao [`crate::consensus::MysticetiConsensusEngine`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HyperspaceBootstrapConfig {
    pub peers: Vec<PeerEndpoint>,
    pub allowed_clients: Vec<[u8; 32]>,
    pub trusted_afir_keys: Vec<MlDsa65PublicKey>,
    pub trusted_mmr_pqc_keys: Vec<MlDsa65PublicKey>,
    pub trusted_mmr_ed25519_keys: Vec<[u8; 32]>,
    pub gateway_policy: Option<GatewayTrustPolicy>,
}

fn decode_ed25519_pubkey_hex(field: &str, raw_hex: &str) -> Result<[u8; 32], BootstrapConfigError> {
    let trimmed = raw_hex.trim();
    let bytes = hex::decode(trimmed).map_err(|e| BootstrapConfigError::InvalidHex {
        field: field.to_string(),
        detail: e.to_string(),
    })?;
    if bytes.len() != 32 {
        return Err(BootstrapConfigError::InvalidKeyLength {
            field: field.to_string(),
            expected: 32,
            actual: bytes.len(),
        });
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    VerifyingKey::from_bytes(&arr).map_err(|_| BootstrapConfigError::InvalidEd25519PublicKey {
        field: field.to_string(),
    })?;
    Ok(arr)
}

fn decode_mldsa65_pubkey_hex(
    field: &str,
    raw_hex: &str,
) -> Result<MlDsa65PublicKey, BootstrapConfigError> {
    let trimmed = raw_hex.trim();
    let bytes = hex::decode(trimmed).map_err(|e| BootstrapConfigError::InvalidHex {
        field: field.to_string(),
        detail: e.to_string(),
    })?;
    if bytes.len() != MLDSA65_PUBLIC_KEY_LEN {
        return Err(BootstrapConfigError::InvalidKeyLength {
            field: field.to_string(),
            expected: MLDSA65_PUBLIC_KEY_LEN,
            actual: bytes.len(),
        });
    }
    Ok(MlDsa65PublicKey { key_bytes: bytes })
}

impl HyperspaceBootstrapConfig {
    /// Lê e valida um manifesto de bootstrap JSON a partir de `path` (comportamento fail-closed).
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, BootstrapConfigError> {
        let path_ref = path.as_ref();
        let content = fs::read_to_string(path_ref).map_err(|source| BootstrapConfigError::Io {
            path: path_ref.to_path_buf(),
            source,
        })?;
        Self::from_json_str(&content)
    }

    /// Faz o parsing e a validação estrita de um manifesto de bootstrap JSON.
    pub fn from_json_str(raw: &str) -> Result<Self, BootstrapConfigError> {
        let manifest: RawBootstrapManifest = serde_json::from_str(raw)?;

        let mut peers = Vec::with_capacity(manifest.peers.len());
        for (idx, peer) in manifest.peers.into_iter().enumerate() {
            let field = format!("peers[{idx}]");
            if peer.node_id.trim().is_empty() {
                return Err(BootstrapConfigError::InvalidPeerEndpoint {
                    field,
                    detail: "node_id não pode ser vazio".to_string(),
                });
            }
            let pubkey =
                decode_ed25519_pubkey_hex(&format!("{field}.pubkey_hex"), &peer.pubkey_hex)?;
            peers.push(PeerEndpoint {
                node_id: peer.node_id,
                addr: peer.addr,
                pubkey,
            });
        }

        let mut allowed_clients = Vec::with_capacity(manifest.allowed_clients.len());
        for (idx, client_hex) in manifest.allowed_clients.iter().enumerate() {
            let pubkey = decode_ed25519_pubkey_hex(&format!("allowed_clients[{idx}]"), client_hex)?;
            allowed_clients.push(pubkey);
        }

        let mut trusted_afir_keys = Vec::with_capacity(manifest.trusted_afir_keys.len());
        for (idx, key_hex) in manifest.trusted_afir_keys.iter().enumerate() {
            let pk = decode_mldsa65_pubkey_hex(&format!("trusted_afir_keys[{idx}]"), key_hex)?;
            trusted_afir_keys.push(pk);
        }

        let mut trusted_mmr_pqc_keys = Vec::with_capacity(manifest.trusted_mmr_pqc_keys.len());
        for (idx, key_hex) in manifest.trusted_mmr_pqc_keys.iter().enumerate() {
            let pk = decode_mldsa65_pubkey_hex(&format!("trusted_mmr_pqc_keys[{idx}]"), key_hex)?;
            trusted_mmr_pqc_keys.push(pk);
        }

        let mut trusted_mmr_ed25519_keys =
            Vec::with_capacity(manifest.trusted_mmr_ed25519_keys.len());
        for (idx, key_hex) in manifest.trusted_mmr_ed25519_keys.iter().enumerate() {
            let pk =
                decode_ed25519_pubkey_hex(&format!("trusted_mmr_ed25519_keys[{idx}]"), key_hex)?;
            trusted_mmr_ed25519_keys.push(pk);
        }

        let gateway_policy = if let Some(policy_spec) = manifest.gateway_policy {
            let mut roots = Vec::with_capacity(policy_spec.trusted_gateways.len());
            let mut seen_ids = HashSet::new();
            for (idx, gw) in policy_spec.trusted_gateways.into_iter().enumerate() {
                let field = format!("gateway_policy.trusted_gateways[{idx}]");
                if gw.gateway_id.trim().is_empty() {
                    return Err(BootstrapConfigError::InvalidGatewayPolicy(format!(
                        "{field}.gateway_id não pode ser vazio"
                    )));
                }
                if !seen_ids.insert(gw.gateway_id.clone()) {
                    return Err(BootstrapConfigError::InvalidGatewayPolicy(format!(
                        "gateway_id duplicado em {field}: '{}'",
                        gw.gateway_id
                    )));
                }
                let pqc_pubkey = decode_mldsa65_pubkey_hex(
                    &format!("{field}.pqc_pubkey_hex"),
                    &gw.pqc_pubkey_hex,
                )?;
                let ed25519_pubkey = decode_ed25519_pubkey_hex(
                    &format!("{field}.ed25519_pubkey_hex"),
                    &gw.ed25519_pubkey_hex,
                )?;
                roots.push(GatewayTrustRoot {
                    gateway_id: gw.gateway_id,
                    pqc_pubkey,
                    ed25519_pubkey,
                });
            }
            let policy =
                GatewayTrustPolicy::quorum(roots, policy_spec.required_quorum).map_err(|e| {
                    BootstrapConfigError::InvalidGatewayPolicy(format!(
                        "quórum inválido (required_quorum={}): {e}",
                        policy_spec.required_quorum
                    ))
                })?;
            Some(policy)
        } else {
            None
        };

        Ok(Self {
            peers,
            allowed_clients,
            trusted_afir_keys,
            trusted_mmr_pqc_keys,
            trusted_mmr_ed25519_keys,
            gateway_policy,
        })
    }
}

/// Manifesto validado do comitê Mysticeti (`node_id -> MlDsa65PublicKey`) carregado
/// a partir de um arquivo JSON apontado por [`COMMITTEE_PATH_ENV`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitteeManifest {
    pub validators: BTreeMap<String, MlDsa65PublicKey>,
}

impl CommitteeManifest {
    /// Lê e valida um manifesto JSON de comitê Mysticeti a partir de `path` (comportamento fail-closed).
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, BootstrapConfigError> {
        let path_ref = path.as_ref();
        let content = fs::read_to_string(path_ref).map_err(|source| BootstrapConfigError::Io {
            path: path_ref.to_path_buf(),
            source,
        })?;
        Self::from_json_str(&content)
    }

    /// Faz o parsing e a validação estrita de um mapa JSON `node_id -> mldsa65_pubkey_hex`.
    pub fn from_json_str(raw: &str) -> Result<Self, BootstrapConfigError> {
        let raw_map: BTreeMap<String, String> = serde_json::from_str(raw)?;
        if raw_map.is_empty() {
            return Err(BootstrapConfigError::InvalidCommittee {
                field: "committee".to_string(),
                detail: "comitê não pode ser vazio".to_string(),
            });
        }

        let mut validators = BTreeMap::new();
        for (node_id, pubkey_hex) in raw_map {
            if node_id.trim().is_empty() {
                return Err(BootstrapConfigError::InvalidCommittee {
                    field: "committee".to_string(),
                    detail: "node_id não pode ser vazio".to_string(),
                });
            }
            let pubkey = decode_mldsa65_pubkey_hex(&format!("committee.{node_id}"), &pubkey_hex)?;
            validators.insert(node_id, pubkey);
        }

        Ok(Self { validators })
    }

    /// Consome o manifesto e retorna o mapa `node_id -> MlDsa65PublicKey` validado.
    pub fn into_validators(self) -> BTreeMap<String, MlDsa65PublicKey> {
        self.validators
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_crypto::MlDsa65KeyPair;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;

    #[test]
    fn test_bootstrap_config_parses_full_manifest() {
        let peer_sk = SigningKey::generate(&mut OsRng);
        let client_sk = SigningKey::generate(&mut OsRng);
        let afir_kp = MlDsa65KeyPair::generate();
        let mmr_pqc_kp = MlDsa65KeyPair::generate();
        let mmr_ed_sk = SigningKey::generate(&mut OsRng);
        let gw_pqc_kp = MlDsa65KeyPair::generate();
        let gw_ed_sk = SigningKey::generate(&mut OsRng);

        let json = serde_json::json!({
            "peers": [
                {
                    "node_id": "peer-1",
                    "addr": "127.0.0.1:9200",
                    "pubkey_hex": hex::encode(peer_sk.verifying_key().to_bytes())
                }
            ],
            "allowed_clients": [
                hex::encode(client_sk.verifying_key().to_bytes())
            ],
            "trusted_afir_keys": [
                hex::encode(&afir_kp.public.key_bytes)
            ],
            "trusted_mmr_pqc_keys": [
                hex::encode(&mmr_pqc_kp.public.key_bytes)
            ],
            "trusted_mmr_ed25519_keys": [
                hex::encode(mmr_ed_sk.verifying_key().to_bytes())
            ],
            "gateway_policy": {
                "trusted_gateways": [
                    {
                        "gateway_id": "gw-1",
                        "pqc_pubkey_hex": hex::encode(&gw_pqc_kp.public.key_bytes),
                        "ed25519_pubkey_hex": hex::encode(gw_ed_sk.verifying_key().to_bytes())
                    }
                ],
                "required_quorum": 1
            }
        });

        let cfg = HyperspaceBootstrapConfig::from_json_str(&json.to_string())
            .expect("manifesto válido deve ser carregado");
        assert_eq!(cfg.peers.len(), 1);
        assert_eq!(cfg.peers[0].node_id, "peer-1");
        assert_eq!(cfg.peers[0].pubkey, peer_sk.verifying_key().to_bytes());
        assert_eq!(
            cfg.allowed_clients,
            vec![client_sk.verifying_key().to_bytes()]
        );
        assert_eq!(cfg.trusted_afir_keys, vec![afir_kp.public]);
        assert_eq!(cfg.trusted_mmr_pqc_keys, vec![mmr_pqc_kp.public]);
        assert_eq!(
            cfg.trusted_mmr_ed25519_keys,
            vec![mmr_ed_sk.verifying_key().to_bytes()]
        );
        let policy = cfg.gateway_policy.expect("gateway_policy presente");
        assert_eq!(policy.required_quorum, 1);
        assert_eq!(policy.trusted_gateways.len(), 1);
        assert_eq!(policy.trusted_gateways[0].gateway_id, "gw-1");
    }

    #[test]
    fn test_bootstrap_config_rejects_malformed_and_invalid_keys_fail_closed() {
        assert!(matches!(
            HyperspaceBootstrapConfig::from_json_str("{json-invalido"),
            Err(BootstrapConfigError::InvalidJson(_))
        ));

        assert!(matches!(
            HyperspaceBootstrapConfig::from_json_str(r#"{"campo_desconhecido": true}"#),
            Err(BootstrapConfigError::InvalidJson(_))
        ));

        assert!(matches!(
            HyperspaceBootstrapConfig::from_json_str(r#"{"allowed_clients": ["abcd"]}"#),
            Err(BootstrapConfigError::InvalidKeyLength {
                expected: 32,
                actual: 2,
                ..
            })
        ));

        assert!(matches!(
            HyperspaceBootstrapConfig::from_json_str(r#"{"trusted_afir_keys": ["0011"]}"#),
            Err(BootstrapConfigError::InvalidKeyLength {
                expected: MLDSA65_PUBLIC_KEY_LEN,
                actual: 2,
                ..
            })
        ));

        assert!(matches!(
            HyperspaceBootstrapConfig::from_json_str(
                r#"{"gateway_policy": {"trusted_gateways": [], "required_quorum": 1}}"#
            ),
            Err(BootstrapConfigError::InvalidGatewayPolicy(_))
        ));

        let missing =
            HyperspaceBootstrapConfig::from_file("/tmp/nao-existe-hyperspace-bootstrap.json");
        assert!(matches!(missing, Err(BootstrapConfigError::Io { .. })));
    }

    #[test]
    fn test_committee_manifest_parses_valid_map() {
        let val_1 = MlDsa65KeyPair::generate();
        let val_2 = MlDsa65KeyPair::generate();

        let json = serde_json::json!({
            "val-1": hex::encode(&val_1.public.key_bytes),
            "val-2": hex::encode(&val_2.public.key_bytes)
        });

        let manifest = CommitteeManifest::from_json_str(&json.to_string())
            .expect("manifesto de comitê válido deve ser carregado");
        assert_eq!(manifest.validators.len(), 2);
        assert_eq!(manifest.validators.get("val-1"), Some(&val_1.public));
        assert_eq!(manifest.validators.get("val-2"), Some(&val_2.public));

        let validators = manifest.into_validators();
        assert_eq!(validators.get("val-1"), Some(&val_1.public));
        assert_eq!(validators.get("val-2"), Some(&val_2.public));
    }

    #[test]
    fn test_committee_manifest_rejects_empty_malformed_and_invalid_keys_fail_closed() {
        assert!(matches!(
            CommitteeManifest::from_json_str("{json-invalido"),
            Err(BootstrapConfigError::InvalidJson(_))
        ));

        assert!(matches!(
            CommitteeManifest::from_json_str("[]"),
            Err(BootstrapConfigError::InvalidJson(_))
        ));

        assert!(matches!(
            CommitteeManifest::from_json_str("{}"),
            Err(BootstrapConfigError::InvalidCommittee { .. })
        ));

        let val_1 = MlDsa65KeyPair::generate();
        let empty_node_id = serde_json::json!({
            "   ": hex::encode(&val_1.public.key_bytes)
        });
        assert!(matches!(
            CommitteeManifest::from_json_str(&empty_node_id.to_string()),
            Err(BootstrapConfigError::InvalidCommittee { .. })
        ));

        assert!(matches!(
            CommitteeManifest::from_json_str(r#"{"val-1": "zzzz"}"#),
            Err(BootstrapConfigError::InvalidHex { .. })
        ));

        assert!(matches!(
            CommitteeManifest::from_json_str(r#"{"val-1": "0011"}"#),
            Err(BootstrapConfigError::InvalidKeyLength {
                expected: MLDSA65_PUBLIC_KEY_LEN,
                actual: 2,
                ..
            })
        ));

        let missing = CommitteeManifest::from_file("/tmp/nao-existe-hyperspace-committee.json");
        assert!(matches!(missing, Err(BootstrapConfigError::Io { .. })));
    }
}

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
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Nome padrão da variável de ambiente para o caminho do manifesto JSON de bootstrap P2P.
pub const BOOTSTRAP_CONFIG_PATH_ENV: &str = "HYPERSPACE_BOOTSTRAP_CONFIG_PATH";

/// Nome padrão da variável de ambiente para o caminho do manifesto JSON do comitê Mysticeti.
pub const COMMITTEE_PATH_ENV: &str = "HYPERSPACE_COMMITTEE_PATH";

/// Tamanho máximo aceito para arquivos JSON de manifesto de bootstrap e comitê P2P (4 MiB).
pub const MAX_BOOTSTRAP_CONFIG_BYTES: usize = 4 * 1024 * 1024;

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
    InvalidJson(#[from] arkhe_core::CanonicalError),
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
    #[error("validador inválido em '{field}': {detail}")]
    InvalidValidator { field: String, detail: String },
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

/// Especificação serializável de um validador L1 (ML-DSA-65) no manifesto JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapValidatorSpec {
    pub node_id: String,
    pub mldsa65_pubkey_hex: String,
}

#[derive(Clone, Debug, Default)]
struct RawValidators(Vec<(String, String)>);

impl<'de> Deserialize<'de> for RawValidators {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RawValidatorsVisitor;

        impl<'de> Visitor<'de> for RawValidatorsVisitor {
            type Value = RawValidators;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(
                    "um mapa JSON {node_id: mldsa65_pubkey_hex} ou lista de objetos {node_id, mldsa65_pubkey_hex}",
                )
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut entries = Vec::new();
                while let Some((node_id, pubkey_hex)) = map.next_entry::<String, String>()? {
                    entries.push((node_id, pubkey_hex));
                }
                Ok(RawValidators(entries))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut entries = Vec::new();
                while let Some(spec) = seq.next_element::<BootstrapValidatorSpec>()? {
                    entries.push((spec.node_id, spec.mldsa65_pubkey_hex));
                }
                Ok(RawValidators(entries))
            }
        }

        deserializer
            .deserialize_any(RawValidatorsVisitor)
            .map_err(de::Error::custom)
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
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
    #[serde(default)]
    validators: RawValidators,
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
    pub validators: BTreeMap<String, MlDsa65PublicKey>,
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

fn read_bootstrap_json_file(path: &Path) -> Result<String, BootstrapConfigError> {
    #[cfg(not(unix))]
    {
        let sym_meta =
            std::fs::symlink_metadata(path).map_err(|source| BootstrapConfigError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if sym_meta.file_type().is_symlink() {
            return Err(BootstrapConfigError::Io {
                path: path.to_path_buf(),
                source: io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "manifesto de bootstrap '{}' não pode ser symlink (fail-closed)",
                        path.display()
                    ),
                ),
            });
        }
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }

    let file = opts.open(path).map_err(|source| {
        #[cfg(unix)]
        let source = if source.raw_os_error() == Some(libc::ELOOP) {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "manifesto de bootstrap '{}' é um link simbólico (symlink) rejeitado por O_NOFOLLOW",
                    path.display()
                ),
            )
        } else {
            source
        };
        BootstrapConfigError::Io {
            path: path.to_path_buf(),
            source,
        }
    })?;

    let meta = file.metadata().map_err(|source| BootstrapConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !meta.is_file() {
        return Err(BootstrapConfigError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "manifesto de bootstrap '{}' deve ser um arquivo regular (fail-closed)",
                    path.display()
                ),
            ),
        });
    }
    if meta.len() > MAX_BOOTSTRAP_CONFIG_BYTES as u64 {
        return Err(BootstrapConfigError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "manifesto de bootstrap '{}' excede o limite máximo de {MAX_BOOTSTRAP_CONFIG_BYTES} bytes",
                    path.display()
                ),
            ),
        });
    }

    let cap = usize::try_from(meta.len())
        .unwrap_or(0)
        .min(MAX_BOOTSTRAP_CONFIG_BYTES);
    let mut bytes = Vec::with_capacity(cap);
    file.take(MAX_BOOTSTRAP_CONFIG_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| BootstrapConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if bytes.len() > MAX_BOOTSTRAP_CONFIG_BYTES {
        return Err(BootstrapConfigError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "manifesto de bootstrap '{}' excede o limite máximo de {MAX_BOOTSTRAP_CONFIG_BYTES} bytes",
                    path.display()
                ),
            ),
        });
    }

    String::from_utf8(bytes).map_err(|err| BootstrapConfigError::Io {
        path: path.to_path_buf(),
        source: io::Error::new(io::ErrorKind::InvalidData, err),
    })
}

impl HyperspaceBootstrapConfig {
    /// Lê e valida um manifesto de bootstrap JSON a partir de `path` (comportamento fail-closed).
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, BootstrapConfigError> {
        let content = read_bootstrap_json_file(path.as_ref())?;
        Self::from_json_str(&content)
    }

    /// Faz o parsing e a validação estrita de um manifesto de bootstrap JSON.
    pub fn from_json_str(raw: &str) -> Result<Self, BootstrapConfigError> {
        let manifest: RawBootstrapManifest = arkhe_core::from_strict_json_slice(raw.as_bytes())?;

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

        let mut validators = BTreeMap::new();
        for (idx, (node_id, pubkey_hex)) in manifest.validators.0.into_iter().enumerate() {
            let field = format!("validators[{idx}]");
            if node_id.trim().is_empty() {
                return Err(BootstrapConfigError::InvalidValidator {
                    field,
                    detail: "node_id não pode ser vazio".to_string(),
                });
            }
            if validators.contains_key(&node_id) {
                return Err(BootstrapConfigError::InvalidValidator {
                    field,
                    detail: format!("node_id duplicado: '{node_id}'"),
                });
            }
            let pk = decode_mldsa65_pubkey_hex(
                &format!("validators.{node_id}.mldsa65_pubkey_hex"),
                &pubkey_hex,
            )?;
            validators.insert(node_id, pk);
        }

        Ok(Self {
            peers,
            allowed_clients,
            trusted_afir_keys,
            trusted_mmr_pqc_keys,
            trusted_mmr_ed25519_keys,
            gateway_policy,
            validators,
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
        let content = read_bootstrap_json_file(path.as_ref())?;
        Self::from_json_str(&content)
    }

    /// Faz o parsing e a validação estrita de um mapa JSON `node_id -> mldsa65_pubkey_hex`.
    pub fn from_json_str(raw: &str) -> Result<Self, BootstrapConfigError> {
        let raw_map: BTreeMap<String, String> = arkhe_core::from_strict_json_slice(raw.as_bytes())?;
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

    #[test]
    fn test_bootstrap_config_parses_validators_map_and_list_and_rejects_invalid_entries() {
        let val_a = MlDsa65KeyPair::generate();
        let val_b = MlDsa65KeyPair::generate();
        let pk_a_hex = hex::encode(&val_a.public.key_bytes);
        let pk_b_hex = hex::encode(&val_b.public.key_bytes);

        let map_json = serde_json::json!({
            "validators": {
                "node-a": pk_a_hex,
                "node-b": pk_b_hex
            }
        });
        let cfg_map = HyperspaceBootstrapConfig::from_json_str(&map_json.to_string())
            .expect("mapa de validadores válido deve ser aceito");
        assert_eq!(cfg_map.validators.len(), 2);
        assert_eq!(cfg_map.validators.get("node-a"), Some(&val_a.public));
        assert_eq!(cfg_map.validators.get("node-b"), Some(&val_b.public));

        let list_json = serde_json::json!({
            "validators": [
                { "node_id": "node-a", "mldsa65_pubkey_hex": pk_a_hex },
                { "node_id": "node-b", "mldsa65_pubkey_hex": pk_b_hex }
            ]
        });
        let cfg_list = HyperspaceBootstrapConfig::from_json_str(&list_json.to_string())
            .expect("lista de validadores válida deve ser aceita");
        assert_eq!(cfg_list.validators, cfg_map.validators);

        // Chave ML-DSA-65 com tamanho diferente de 1952 bytes deve falhar fechado.
        assert!(matches!(
            HyperspaceBootstrapConfig::from_json_str(r#"{"validators": {"node-a": "0011"}}"#),
            Err(BootstrapConfigError::InvalidKeyLength {
                expected: MLDSA65_PUBLIC_KEY_LEN,
                actual: 2,
                ..
            })
        ));

        // node_id vazio deve falhar fechado.
        let empty_id_json = serde_json::json!({
            "validators": {
                "   ": pk_a_hex
            }
        });
        assert!(matches!(
            HyperspaceBootstrapConfig::from_json_str(&empty_id_json.to_string()),
            Err(BootstrapConfigError::InvalidValidator { .. })
        ));

        // node_id duplicado em mapa JSON deve falhar fechado na camada JSON estrita.
        let dup_map_raw =
            format!(r#"{{"validators": {{"node-a": "{pk_a_hex}", "node-a": "{pk_b_hex}"}}}}"#);
        assert!(matches!(
            HyperspaceBootstrapConfig::from_json_str(&dup_map_raw),
            Err(BootstrapConfigError::InvalidJson(
                arkhe_core::CanonicalError::DuplicateJsonKey(ref key)
            )) if key == "node-a"
        ));

        // Chave duplicada em manifesto de comitê também deve falhar fechado na camada JSON estrita.
        let dup_committee_raw = format!(r#"{{"node-a": "{pk_a_hex}", "node-a": "{pk_b_hex}"}}"#);
        assert!(matches!(
            CommitteeManifest::from_json_str(&dup_committee_raw),
            Err(BootstrapConfigError::InvalidJson(
                arkhe_core::CanonicalError::DuplicateJsonKey(ref key)
            )) if key == "node-a"
        ));

        // node_id duplicado em lista JSON deve falhar fechado.
        let dup_list_json = serde_json::json!({
            "validators": [
                { "node_id": "node-a", "mldsa65_pubkey_hex": pk_a_hex },
                { "node_id": "node-a", "mldsa65_pubkey_hex": pk_b_hex }
            ]
        });
        assert!(matches!(
            HyperspaceBootstrapConfig::from_json_str(&dup_list_json.to_string()),
            Err(BootstrapConfigError::InvalidValidator { .. })
        ));
    }

    #[test]
    fn from_file_rejects_symlink_non_regular_and_oversize_fail_closed() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let dir = std::env::temp_dir().join(format!(
            "arkhe-bootstrap-hardening-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let valid_bootstrap_path = dir.join("bootstrap.json");
        std::fs::write(&valid_bootstrap_path, b"{}").unwrap();

        let val_1 = MlDsa65KeyPair::generate();
        let valid_committee_json = serde_json::json!({
            "val-1": hex::encode(&val_1.public.key_bytes)
        })
        .to_string();
        let valid_committee_path = dir.join("committee.json");
        std::fs::write(&valid_committee_path, &valid_committee_json).unwrap();

        // 1. Diretório (não-regular) deve falhar fechado com Io(InvalidInput).
        let dir_err = HyperspaceBootstrapConfig::from_file(&dir)
            .expect_err("diretório não pode ser aceito como manifesto de bootstrap");
        assert!(
            matches!(
                dir_err,
                BootstrapConfigError::Io { ref source, .. }
                    if source.kind() == std::io::ErrorKind::InvalidInput
            ),
            "esperado BootstrapConfigError::Io(InvalidInput) para diretório, obtido {dir_err:?}"
        );

        // 2. Symlink apontando para manifesto JSON válido deve falhar fechado (O_NOFOLLOW -> InvalidInput).
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let sym_bootstrap = dir.join("symlink-bootstrap.json");
            symlink(&valid_bootstrap_path, &sym_bootstrap).expect("criar symlink de bootstrap");
            let sym_err = HyperspaceBootstrapConfig::from_file(&sym_bootstrap)
                .expect_err("symlink de manifesto de bootstrap deve ser rejeitado por O_NOFOLLOW");
            assert!(
                matches!(
                    sym_err,
                    BootstrapConfigError::Io { ref source, .. }
                        if source.kind() == std::io::ErrorKind::InvalidInput
                ),
                "esperado BootstrapConfigError::Io(InvalidInput) para symlink, obtido {sym_err:?}"
            );

            let sym_committee = dir.join("symlink-committee.json");
            symlink(&valid_committee_path, &sym_committee).expect("criar symlink de comitê");
            let committee_sym_err = CommitteeManifest::from_file(&sym_committee)
                .expect_err("symlink de manifesto de comitê deve ser rejeitado por O_NOFOLLOW");
            assert!(
                matches!(
                    committee_sym_err,
                    BootstrapConfigError::Io { ref source, .. }
                        if source.kind() == std::io::ErrorKind::InvalidInput
                ),
                "esperado BootstrapConfigError::Io(InvalidInput) para symlink de comitê, obtido {committee_sym_err:?}"
            );
        }

        // 3. Arquivo JSON válido acima de MAX_BOOTSTRAP_CONFIG_BYTES deve falhar fechado com Io(InvalidData).
        let oversize_path = dir.join("oversize-bootstrap.json");
        let mut oversize_payload = vec![b' '; MAX_BOOTSTRAP_CONFIG_BYTES + 1];
        oversize_payload[0] = b'{';
        oversize_payload[MAX_BOOTSTRAP_CONFIG_BYTES] = b'}';
        std::fs::write(&oversize_path, &oversize_payload).expect("gravar JSON oversize");

        let oversize_err = HyperspaceBootstrapConfig::from_file(&oversize_path).expect_err(
            "manifesto de bootstrap acima de MAX_BOOTSTRAP_CONFIG_BYTES deve ser rejeitado",
        );
        assert!(
            matches!(
                oversize_err,
                BootstrapConfigError::Io { ref source, .. }
                    if source.kind() == std::io::ErrorKind::InvalidData
            ),
            "esperado BootstrapConfigError::Io(InvalidData) para arquivo oversize, obtido {oversize_err:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}

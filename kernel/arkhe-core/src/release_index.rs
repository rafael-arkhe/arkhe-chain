//! Índice agregado cross-repo de manifestos de release (`AKG:RELEASE_INDEX:v1`).
//!
//! Reaproveita a codificação AKG-CBOR-v1 canônica e o digest BLAKE3 de
//! [`ReleaseManifest`](crate::release::ReleaseManifest) para vincular os
//! manifestos de release assinados de `arkhe`, `arkhe-chain` e `quadratic-agi`,
//! garantindo cobertura fail-closed de repositórios e famílias de interface.

use crate::canonical::{decode_canonical, Cbor, DecodeError};
use crate::release::{
    bytes, digest, is_id, nullable, text, uint, Fields, ReleaseError, ReleaseManifest,
};
use crate::{CanonicalEncode, Digest32};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const CROSS_REPO_RELEASE_INDEX_VERSION: u64 = 1;

/// Repositórios canônicos obrigatórios em todo índice agregado de release.
/// Ordenados estritamente em ordem crescente de bytes ASCII.
pub const CANONICAL_REPOS: [&str; 3] = ["arkhe", "arkhe-chain", "quadratic-agi"];

/// Famílias de interface canônicas exigidas por padrão no release train.
/// Ordenadas estritamente em ordem crescente de bytes ASCII.
pub const REQUIRED_INTERFACE_FAMILIES: [InterfaceFamily; 4] = [
    InterfaceFamily::Cli,
    InterfaceFamily::Desktop,
    InterfaceFamily::Mobile,
    InterfaceFamily::Sdk,
];

/// Família de interface empacotada e distribuída por um manifesto de release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InterfaceFamily {
    Cli,
    Desktop,
    Mobile,
    Sdk,
    Web,
}

impl InterfaceFamily {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::Desktop => "desktop",
            Self::Mobile => "mobile",
            Self::Sdk => "sdk",
            Self::Web => "web",
        }
    }

    pub fn parse(value: &str) -> Result<Self, ReleaseIndexError> {
        match value {
            "cli" => Ok(Self::Cli),
            "desktop" => Ok(Self::Desktop),
            "mobile" => Ok(Self::Mobile),
            "sdk" => Ok(Self::Sdk),
            "web" => Ok(Self::Web),
            _ => Err(ReleaseIndexError::Schema("unknown interface family")),
        }
    }
}

/// Referência canônica a um `ReleaseManifest` assinado de um repositório.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrossRepoManifestRef {
    /// Nome canônico do repositório (`arkhe`, `arkhe-chain` ou `quadratic-agi`).
    pub repo: String,
    /// Identificador do release, que deve coincidir com `ReleaseManifest::release_id`.
    pub release_id: String,
    /// Digest BLAKE3 canônico (`ReleaseManifest::object_digest()`).
    pub manifest_digest: Digest32,
    /// Digest BLAKE3 não nulo do envelope de assinatura do manifesto.
    pub signature_digest: Digest32,
    /// Famílias de interface cobertas por este manifesto (ordem estritamente crescente).
    pub interface_families: Vec<InterfaceFamily>,
}

/// Índice agregado cross-repo que amarra os manifestos assinados de `arkhe`,
/// `arkhe-chain` e `quadratic-agi` sob um único compromisso CBOR canônico.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrossRepoReleaseIndex {
    pub version: u64,
    pub release_id: String,
    /// `null` apenas para o primeiro índice de uma cadeia; nunca omitido.
    #[serde(deserialize_with = "Option::deserialize")]
    pub prev_index_digest: Option<Digest32>,
    /// Famílias de interface obrigatórias neste release train (ordem estritamente crescente).
    pub required_interface_families: Vec<InterfaceFamily>,
    /// Referências aos manifestos assinados, ordenadas estritamente por `repo`.
    pub manifests: Vec<CrossRepoManifestRef>,
    /// Compromisso BLAKE3 não nulo da política de governança do release.
    pub policy_digest: Digest32,
}

/// Manifesto resolvido fornecido pelo chamador para verificação ponta a ponta.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedRepoManifest<'a> {
    pub repo: &'a str,
    pub manifest_cbor: &'a [u8],
    pub signature_digest: Digest32,
}

/// Resultado verificado da validação cross-repo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCrossRepoRelease {
    pub index: CrossRepoReleaseIndex,
    pub index_digest: Digest32,
    pub manifests: BTreeMap<String, ReleaseManifest>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReleaseIndexError {
    #[error("canonical CBOR: {0}")]
    Cbor(#[from] DecodeError),
    #[error("referenced ReleaseManifest for `{repo}`: {source}")]
    Manifest {
        repo: String,
        #[source]
        source: ReleaseError,
    },
    #[error("schema: {0}")]
    Schema(&'static str),
    #[error("digest does not match the expected cross-repo index commitment")]
    DigestMismatch,
    #[error("missing required repository `{0}`")]
    MissingRepository(&'static str),
    #[error("unknown repository `{0}`")]
    UnknownRepository(String),
    #[error("missing required interface family `{0:?}`")]
    MissingInterfaceFamily(InterfaceFamily),
    #[error("unsigned release manifest for repository `{0}`")]
    UnsignedManifest(String),
    #[error("release_id mismatch for repository `{0}`")]
    ReleaseIdMismatch(String),
    #[error("signature digest mismatch for repository `{0}`")]
    SignatureDigestMismatch(String),
}

impl CrossRepoReleaseIndex {
    /// Valida invariantes estruturais, cobertura dos 3 repositórios canônicos,
    /// não nulidade de digests de assinatura/política e cobertura das famílias
    /// de interface obrigatórias.
    pub fn validate(&self) -> Result<(), ReleaseIndexError> {
        if self.version != CROSS_REPO_RELEASE_INDEX_VERSION {
            return Err(ReleaseIndexError::Schema("unsupported version"));
        }
        if !is_id(&self.release_id) {
            return Err(ReleaseIndexError::Schema("release_id"));
        }
        if self.policy_digest == Digest32::ZERO {
            return Err(ReleaseIndexError::Schema("policy_digest must be non-zero"));
        }
        if self.required_interface_families.is_empty() {
            return Err(ReleaseIndexError::Schema(
                "required_interface_families empty",
            ));
        }
        if self
            .required_interface_families
            .windows(2)
            .any(|w| w[0] >= w[1])
        {
            return Err(ReleaseIndexError::Schema(
                "required_interface_families not strictly ascending",
            ));
        }
        if self.manifests.is_empty() {
            return Err(ReleaseIndexError::Schema("manifests empty"));
        }
        if self
            .manifests
            .windows(2)
            .any(|w| w[0].repo.as_bytes() >= w[1].repo.as_bytes())
        {
            return Err(ReleaseIndexError::Schema(
                "manifests not strictly ascending by repo",
            ));
        }

        let mut present_repos = BTreeSet::new();
        let mut covered_families = BTreeSet::new();

        for entry in &self.manifests {
            if !CANONICAL_REPOS.contains(&entry.repo.as_str()) {
                return Err(ReleaseIndexError::UnknownRepository(entry.repo.clone()));
            }
            if !is_id(&entry.release_id) {
                return Err(ReleaseIndexError::Schema("manifest release_id"));
            }
            if entry.manifest_digest == Digest32::ZERO {
                return Err(ReleaseIndexError::Schema(
                    "manifest_digest must be non-zero",
                ));
            }
            if entry.signature_digest == Digest32::ZERO {
                return Err(ReleaseIndexError::UnsignedManifest(entry.repo.clone()));
            }
            if entry.interface_families.is_empty() {
                return Err(ReleaseIndexError::Schema("interface_families empty"));
            }
            if entry.interface_families.windows(2).any(|w| w[0] >= w[1]) {
                return Err(ReleaseIndexError::Schema(
                    "interface_families not strictly ascending",
                ));
            }
            present_repos.insert(entry.repo.as_str());
            covered_families.extend(entry.interface_families.iter().copied());
        }

        for required_repo in CANONICAL_REPOS {
            if !present_repos.contains(required_repo) {
                return Err(ReleaseIndexError::MissingRepository(required_repo));
            }
        }

        for &required_family in &self.required_interface_families {
            if !covered_families.contains(&required_family) {
                return Err(ReleaseIndexError::MissingInterfaceFamily(required_family));
            }
        }

        Ok(())
    }

    pub fn to_cbor(&self) -> Cbor {
        let opt = |v: Option<Cbor>| v.unwrap_or(Cbor::Null);
        let map = |pairs: Vec<(&str, Cbor)>| {
            Cbor::Map(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
        };
        map(vec![
            ("version", Cbor::Uint(self.version)),
            ("release_id", Cbor::Text(self.release_id.clone())),
            ("prev_index_digest", opt(self.prev_index_digest.map(bytes))),
            (
                "required_interface_families",
                Cbor::Array(
                    self.required_interface_families
                        .iter()
                        .map(|f| Cbor::Text(f.as_str().to_owned()))
                        .collect(),
                ),
            ),
            (
                "manifests",
                Cbor::Array(
                    self.manifests
                        .iter()
                        .map(|entry| {
                            map(vec![
                                ("repo", Cbor::Text(entry.repo.clone())),
                                ("release_id", Cbor::Text(entry.release_id.clone())),
                                ("manifest_digest", bytes(entry.manifest_digest)),
                                ("signature_digest", bytes(entry.signature_digest)),
                                (
                                    "interface_families",
                                    Cbor::Array(
                                        entry
                                            .interface_families
                                            .iter()
                                            .map(|f| Cbor::Text(f.as_str().to_owned()))
                                            .collect(),
                                    ),
                                ),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("policy_digest", bytes(self.policy_digest)),
        ])
    }

    /// Inverso estrito de `canonical_bytes`: rejeita codificações não canônicas,
    /// chaves ausentes ou desconhecidas, tipos inválidos e violações de schema.
    pub fn from_canonical_bytes(input: &[u8]) -> Result<Self, ReleaseIndexError> {
        let value = decode_canonical(input)?;
        let mut top = Fields::new(value).map_err(map_schema)?;
        let index = Self {
            version: uint(top.take("version").map_err(map_schema)?).map_err(map_schema)?,
            release_id: text(top.take("release_id").map_err(map_schema)?).map_err(map_schema)?,
            prev_index_digest: nullable(top.take("prev_index_digest").map_err(map_schema)?, digest)
                .map_err(map_schema)?,
            required_interface_families: decode_families(
                top.take("required_interface_families")
                    .map_err(map_schema)?,
            )?,
            manifests: match top.take("manifests").map_err(map_schema)? {
                Cbor::Array(items) => items
                    .into_iter()
                    .map(|item| {
                        let mut f = Fields::new(item).map_err(map_schema)?;
                        let entry = CrossRepoManifestRef {
                            repo: text(f.take("repo").map_err(map_schema)?).map_err(map_schema)?,
                            release_id: text(f.take("release_id").map_err(map_schema)?)
                                .map_err(map_schema)?,
                            manifest_digest: digest(f.take("manifest_digest").map_err(map_schema)?)
                                .map_err(map_schema)?,
                            signature_digest: digest(
                                f.take("signature_digest").map_err(map_schema)?,
                            )
                            .map_err(map_schema)?,
                            interface_families: decode_families(
                                f.take("interface_families").map_err(map_schema)?,
                            )?,
                        };
                        f.finish().map_err(map_schema)?;
                        Ok(entry)
                    })
                    .collect::<Result<Vec<_>, ReleaseIndexError>>()?,
                _ => return Err(ReleaseIndexError::Schema("manifests type")),
            },
            policy_digest: digest(top.take("policy_digest").map_err(map_schema)?)
                .map_err(map_schema)?,
        };
        top.finish().map_err(map_schema)?;
        index.validate()?;
        Ok(index)
    }

    /// Aceita os bytes recebidos apenas se decodificarem canonicamente, passarem
    /// por `validate()` e coincidirem com o digest esperado.
    pub fn verify_bytes(input: &[u8], expected: Digest32) -> Result<Self, ReleaseIndexError> {
        let index = Self::from_canonical_bytes(input)?;
        if index.object_digest() != expected {
            return Err(ReleaseIndexError::DigestMismatch);
        }
        Ok(index)
    }

    /// Valida o índice agregado contra um compromisso esperado, exige todas as
    /// famílias de interface em `required_families` e verifica os bytes CBOR
    /// canônicos de cada `ReleaseManifest` referenciado via `ReleaseManifest::verify_bytes`.
    pub fn verify_cross_repo(
        index_cbor: &[u8],
        expected_index_digest: Digest32,
        resolved_manifests: &[ResolvedRepoManifest<'_>],
        required_families: &[InterfaceFamily],
    ) -> Result<VerifiedCrossRepoRelease, ReleaseIndexError> {
        if required_families.is_empty() {
            return Err(ReleaseIndexError::Schema(
                "required_interface_families empty",
            ));
        }

        let index = Self::verify_bytes(index_cbor, expected_index_digest)?;

        let declared_required: BTreeSet<InterfaceFamily> =
            index.required_interface_families.iter().copied().collect();
        let covered_families: BTreeSet<InterfaceFamily> = index
            .manifests
            .iter()
            .flat_map(|entry| entry.interface_families.iter().copied())
            .collect();

        for &family in required_families {
            if !declared_required.contains(&family) || !covered_families.contains(&family) {
                return Err(ReleaseIndexError::MissingInterfaceFamily(family));
            }
        }

        let mut by_repo = BTreeMap::new();
        for resolved in resolved_manifests {
            if !CANONICAL_REPOS.contains(&resolved.repo) {
                return Err(ReleaseIndexError::UnknownRepository(
                    resolved.repo.to_owned(),
                ));
            }
            if by_repo.insert(resolved.repo, *resolved).is_some() {
                return Err(ReleaseIndexError::Schema("duplicate resolved repository"));
            }
        }

        let mut verified_manifests = BTreeMap::new();
        for entry in &index.manifests {
            let resolved = by_repo.remove(entry.repo.as_str()).ok_or_else(|| {
                let canonical = CANONICAL_REPOS
                    .iter()
                    .copied()
                    .find(|repo| *repo == entry.repo)
                    .expect("validated canonical repo");
                ReleaseIndexError::MissingRepository(canonical)
            })?;

            if resolved.signature_digest == Digest32::ZERO {
                return Err(ReleaseIndexError::UnsignedManifest(entry.repo.clone()));
            }
            if resolved.signature_digest != entry.signature_digest {
                return Err(ReleaseIndexError::SignatureDigestMismatch(
                    entry.repo.clone(),
                ));
            }

            let manifest =
                ReleaseManifest::verify_bytes(resolved.manifest_cbor, entry.manifest_digest)
                    .map_err(|source| ReleaseIndexError::Manifest {
                        repo: entry.repo.clone(),
                        source,
                    })?;

            if manifest.release_id != entry.release_id {
                return Err(ReleaseIndexError::ReleaseIdMismatch(entry.repo.clone()));
            }

            verified_manifests.insert(entry.repo.clone(), manifest);
        }

        Ok(VerifiedCrossRepoRelease {
            index,
            index_digest: expected_index_digest,
            manifests: verified_manifests,
        })
    }
}

impl CanonicalEncode for CrossRepoReleaseIndex {
    const DOMAIN_OBJECT: &'static [u8] = b"AKG:RELEASE_INDEX:v1\0";

    fn unsigned_projection(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("typed CrossRepoReleaseIndex")
    }

    fn canonical_bytes(&self) -> Vec<u8> {
        self.to_cbor().encode()
    }
}

fn decode_families(value: Cbor) -> Result<Vec<InterfaceFamily>, ReleaseIndexError> {
    match value {
        Cbor::Array(items) => items
            .into_iter()
            .map(|item| {
                let raw = text(item).map_err(map_schema)?;
                InterfaceFamily::parse(&raw)
            })
            .collect(),
        _ => Err(ReleaseIndexError::Schema("interface_families type")),
    }
}

fn map_schema(error: ReleaseError) -> ReleaseIndexError {
    match error {
        ReleaseError::Cbor(err) => ReleaseIndexError::Cbor(err),
        ReleaseError::Schema(msg) => ReleaseIndexError::Schema(msg),
        ReleaseError::DigestMismatch => ReleaseIndexError::DigestMismatch,
    }
}

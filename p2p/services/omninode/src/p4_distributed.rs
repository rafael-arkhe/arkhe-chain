//! Adaptador do backend P4 distribuído do `omninode` sobre [`P4EncryptedStorageClient`]
//! (`KuboIpfsClient` + `LotusFilecoinProofVerifier` via `GatedFilecoinProofVerifier` de `arkhe-p2p`).
//!
//! Não duplica clientes HTTP: toda comunicação com IPFS Kubo (`/api/v0/add`, `/api/v0/pin/add`,
//! `/api/v0/cat`) e Lotus/Boost JSON-RPC (`Filecoin.StateMarketStorageDeal`) é delegada ao
//! crate `integration/arkhe-p2p` com `EndpointPolicy` e validação *fail-closed* (`I-07`, `I-08`).

use crate::storage::{DistributedP4Backend, P4DistributedConfig};
use arkhe_p2p::{
    p4_storage::{
        EncryptedStorageEnvelope, FilecoinDealProof, FilecoinDealQuery, FilecoinPhase4bConfig,
        GatedFilecoinProofVerifier, KuboIpfsClient, P4EncryptedStorageClient, P4StorageError,
        PinReceipt,
    },
    EndpointPolicy,
};
use async_trait::async_trait;

/// Implementação concreta de [`DistributedP4Backend`] delegando integralmente a
/// [`P4EncryptedStorageClient`] (`KuboIpfsClient` + `GatedFilecoinProofVerifier`).
pub struct KuboLotusP4Backend {
    client: P4EncryptedStorageClient<KuboIpfsClient, GatedFilecoinProofVerifier>,
    lotus_configured: bool,
}

impl KuboLotusP4Backend {
    /// Constrói o adaptador a partir de [`P4DistributedConfig`].
    ///
    /// - Retorna `Ok(None)` quando `ipfs_api_url` e `lotus_rpc_url` não estão configurados
    ///   (mantendo armazenamento P4 local SQLite WAL).
    /// - Retorna `Err(P4StorageError::InvalidEndpoint(_))` se `lotus_rpc_url` estiver definido
    ///   sem `ipfs_api_url`, ou se qualquer URL violar a `EndpointPolicy` (*fail-closed*).
    pub fn from_config(config: &P4DistributedConfig) -> Result<Option<Self>, P4StorageError> {
        config.validate().map_err(P4StorageError::InvalidEndpoint)?;

        let Some(ref ipfs_api_url) = config.ipfs_api_url else {
            return Ok(None);
        };

        let policy = EndpointPolicy {
            allow_cleartext_loopback: config.allow_cleartext_loopback,
        };
        let kubo = KuboIpfsClient::new(ipfs_api_url, policy, config.max_storage_bytes)?;

        let filecoin_cfg = match &config.lotus_rpc_url {
            Some(rpc_url) => FilecoinPhase4bConfig {
                enabled: true,
                rpc_url: Some(rpc_url.clone()),
                bearer_token: config.lotus_bearer_token.clone(),
            },
            None => FilecoinPhase4bConfig::disabled(),
        };
        let verifier = GatedFilecoinProofVerifier::from_config(&filecoin_cfg, policy)?;
        let lotus_configured = verifier.is_enabled();

        Ok(Some(Self {
            client: P4EncryptedStorageClient::new(kubo, verifier),
            lotus_configured,
        }))
    }
}

#[async_trait]
impl DistributedP4Backend for KuboLotusP4Backend {
    async fn pin_ciphertext(
        &self,
        envelope: &EncryptedStorageEnvelope,
        ciphertext: &[u8],
    ) -> Result<PinReceipt, P4StorageError> {
        self.client
            .pin_encrypted_ciphertext(envelope, ciphertext)
            .await
    }

    async fn fetch_verified_ciphertext(
        &self,
        envelope: &EncryptedStorageEnvelope,
    ) -> Result<Vec<u8>, P4StorageError> {
        self.client.fetch_verified_ciphertext(envelope).await
    }

    async fn verify_deal(
        &self,
        envelope: &EncryptedStorageEnvelope,
        query: &FilecoinDealQuery,
    ) -> Result<FilecoinDealProof, P4StorageError> {
        self.client.verify_deal_proof(envelope, query).await
    }

    fn is_lotus_configured(&self) -> bool {
        self.lotus_configured
    }
}

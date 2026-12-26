//! Contrato e cliente HTTP autenticado do `arkhe-anchor-gateway` para carimbo de tempo
//! RFC 3161 CMS e coassinaturas Ed25519 de testemunhas.

use crate::Result;
use arkhe_wormgraph::anchor::{TimestampProof, WitnessCosignature};
use async_trait::async_trait;
use std::time::Duration;

/// Timeout padrão de conexão TCP/TLS ao `arkhe-anchor-gateway`.
pub const DEFAULT_GATEWAY_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Timeout padrão total de requisição ao `arkhe-anchor-gateway`.
pub const DEFAULT_GATEWAY_TIMEOUT: Duration = Duration::from_secs(15);
/// Tamanho máximo aceito para o corpo JSON retornado pelo `arkhe-anchor-gateway` (1 MiB).
pub const MAX_GATEWAY_RESPONSE_BYTES: usize = 1024 * 1024;

/// Resultado autenticado do `arkhe-anchor-gateway` contendo prova RFC 3161 CMS e
/// coassinaturas Ed25519 de testemunhas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayCosignOutcome {
    pub timestamp_proof: TimestampProof,
    pub gen_time: u64,
    pub witness_signatures: Vec<WitnessCosignature>,
}

/// Cliente abstrato para solicitar carimbo de tempo RFC 3161 CMS e coassinaturas de
/// testemunhas ao `arkhe-anchor-gateway`.
#[async_trait]
pub trait RitualAnchorGateway: Send + Sync {
    async fn timestamp_and_cosign(
        &self,
        checkpoint_digest: [u8; 32],
        timestamp_imprint: [u8; 32],
        witness_domain: &[u8],
    ) -> Result<GatewayCosignOutcome>;
}

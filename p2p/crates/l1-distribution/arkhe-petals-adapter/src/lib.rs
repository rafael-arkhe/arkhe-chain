use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};

/// Classificação explícita para adaptadores sintéticos restritos a testes.
pub const SYNTHETIC_TEST_ONLY: &str = "SYNTHETIC_TEST_ONLY";

/// Status operacional explícito para stubs indisponíveis em produção.
pub const UNAVAILABLE: &str = "UNAVAILABLE";

/// Status operacional exposto pelo adaptador Petals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdapterStatus {
    /// Indisponível em produção até haver verificação criptográfica independente (`arkhe-afir` / TLS autenticado).
    Unavailable,
    /// Modo sintético habilitado explicitamente apenas para testes.
    SyntheticTestOnly,
}

impl AdapterStatus {
    /// Retorna o código textual canônico do status.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unavailable => UNAVAILABLE,
            Self::SyntheticTestOnly => SYNTHETIC_TEST_ONLY,
        }
    }
}

/// Erro *fail-closed* retornado quando um adaptador sintético/stub é acionado em modo produção.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "FAIL_CLOSED: adaptador sintético `{adapter}` ({status}) bloqueado em modo produção: {reason}"
)]
pub struct SyntheticAdapterBlocked {
    pub adapter: &'static str,
    pub status: &'static str,
    pub reason: &'static str,
}

/// Guarda de runtime *fail-closed* para impedir uso de stubs Petals em modo produção.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProductionGuard {
    allow_synthetic_test_only: bool,
}

impl Default for ProductionGuard {
    fn default() -> Self {
        Self::production()
    }
}

impl ProductionGuard {
    /// Cria um guarda em modo produção (*fail-closed*).
    pub const fn production() -> Self {
        Self {
            allow_synthetic_test_only: false,
        }
    }

    /// Cria um guarda explícito permitindo execução sintética apenas em testes.
    pub const fn synthetic_test_only() -> Self {
        Self {
            allow_synthetic_test_only: true,
        }
    }

    /// Indica se o guarda está em modo produção (*fail-closed*).
    pub const fn is_production(&self) -> bool {
        !self.allow_synthetic_test_only
    }

    /// Retorna o status operacional correspondente ao modo do guarda.
    pub const fn status(&self) -> AdapterStatus {
        if self.allow_synthetic_test_only {
            AdapterStatus::SyntheticTestOnly
        } else {
            AdapterStatus::Unavailable
        }
    }

    /// Bloqueia qualquer execução em modo produção (default) com `SyntheticAdapterBlocked`.
    pub fn ensure_synthetic_allowed(
        &self,
        adapter: &'static str,
        reason: &'static str,
    ) -> Result<(), SyntheticAdapterBlocked> {
        if self.is_production() {
            return Err(SyntheticAdapterBlocked {
                adapter,
                status: UNAVAILABLE,
                reason,
            });
        }
        Ok(())
    }
}

/// Petals layer routing fallback.
/// Note: Petals distributes layers across swarms, but does NOT provide
/// cryptographic integrity proofs. Integrity verification is explicitly
/// delegated to Layer 2 (AFiR / SPICE).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PetalsSwarmNode {
    pub peer_id: String,
    pub start_layer: usize,
    pub end_layer: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PetalsLayerExecution {
    pub session_id: String,
    pub layer_range: (usize, usize),
    pub input_tensor_digest: Digest32,
    pub output_tensor_digest: Digest32,
}

pub struct PetalsFallbackAdapter {
    pub nodes: Vec<PetalsSwarmNode>,
}

impl PetalsFallbackAdapter {
    pub fn new() -> Self {
        Self { nodes: Vec::new() }
    }

    pub fn register_node(&mut self, node: PetalsSwarmNode) {
        self.nodes.push(node);
    }

    /// Simulates running intermediate layers on a Petals peer.
    /// Returns intermediate execution details. The caller must submit this to L2 for AFiR signing.
    pub fn forward_pass(
        &self,
        session_id: &str,
        layer_range: (usize, usize),
        input: &[u8],
    ) -> PetalsLayerExecution {
        let input_tensor_digest = arkhe_core::hash_blake3(input);
        // Emulate forward pass tensor transformation
        let mut out = input.to_vec();
        out.extend_from_slice(b":petals_transformed");
        let output_tensor_digest = arkhe_core::hash_blake3(&out);

        PetalsLayerExecution {
            session_id: session_id.to_string(),
            layer_range,
            input_tensor_digest,
            output_tensor_digest,
        }
    }
}

impl Default for PetalsFallbackAdapter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_petals_forward() {
        let adapter = PetalsFallbackAdapter::new();
        let exec = adapter.forward_pass("sess-1", (0, 8), b"input_embeddings");
        assert_eq!(exec.layer_range, (0, 8));
        assert_ne!(exec.input_tensor_digest, exec.output_tensor_digest);
    }
}

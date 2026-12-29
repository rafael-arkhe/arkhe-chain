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

const PETALS_STUB_REASON: &str =
    "stub Petals sem verificação criptográfica independente (arkhe-afir / TLS autenticado)";

/// Fallback de roteamento de camadas Petals (`SYNTHETIC_TEST_ONLY` / `UNAVAILABLE` em produção).
/// Aviso normativo: este adaptador não realiza verificação criptográfica independente
/// (`arkhe-afir` / TLS autenticado) e falha fechado em modo produção (default).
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
    pub status: AdapterStatus,
}

pub struct PetalsFallbackAdapter {
    pub nodes: Vec<PetalsSwarmNode>,
    guard: ProductionGuard,
}

impl PetalsFallbackAdapter {
    /// Classificação normativa explícita do adaptador stub.
    pub const CLASSIFICATION: &'static str = SYNTHETIC_TEST_ONLY;

    /// Cria o adaptador em modo produção (default *fail-closed*, status `UNAVAILABLE`).
    pub fn new() -> Self {
        Self::with_guard(ProductionGuard::production())
    }

    /// Cria o adaptador em modo sintético explícito apenas para testes (`SYNTHETIC_TEST_ONLY`).
    pub fn new_synthetic_test_only() -> Self {
        Self::with_guard(ProductionGuard::synthetic_test_only())
    }

    /// Cria o adaptador com um `ProductionGuard` explícito.
    pub fn with_guard(guard: ProductionGuard) -> Self {
        Self {
            nodes: Vec::new(),
            guard,
        }
    }

    /// Expõe o status operacional explícito (`UNAVAILABLE` em produção; `SYNTHETIC_TEST_ONLY` em teste explícito).
    pub const fn status(&self) -> AdapterStatus {
        self.guard.status()
    }

    /// Registra um nó de swarm apenas fora de produção; em produção falha fechado.
    pub fn register_node(&mut self, node: PetalsSwarmNode) -> Result<(), SyntheticAdapterBlocked> {
        self.guard
            .ensure_synthetic_allowed("PetalsFallbackAdapter", PETALS_STUB_REASON)?;
        self.nodes.push(node);
        Ok(())
    }

    /// Executa forward pass sintético apenas quando `SYNTHETIC_TEST_ONLY` é habilitado explicitamente.
    /// Em modo produção (default), falha fechado com `SyntheticAdapterBlocked`.
    pub fn forward_pass(
        &self,
        session_id: &str,
        layer_range: (usize, usize),
        input: &[u8],
    ) -> Result<PetalsLayerExecution, SyntheticAdapterBlocked> {
        self.guard
            .ensure_synthetic_allowed("PetalsFallbackAdapter", PETALS_STUB_REASON)?;
        let input_tensor_digest = arkhe_core::hash_blake3(input);
        let mut out = input.to_vec();
        out.extend_from_slice(b":synthetic_test_only");
        let output_tensor_digest = arkhe_core::hash_blake3(&out);

        Ok(PetalsLayerExecution {
            session_id: session_id.to_string(),
            layer_range,
            input_tensor_digest,
            output_tensor_digest,
            status: AdapterStatus::SyntheticTestOnly,
        })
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
    fn neg_p5_petals_stub_must_reject_in_production() {
        assert_eq!(PetalsFallbackAdapter::CLASSIFICATION, SYNTHETIC_TEST_ONLY);

        let mut adapter = PetalsFallbackAdapter::new();
        assert_eq!(adapter.status(), AdapterStatus::Unavailable);
        assert_eq!(adapter.status().as_str(), UNAVAILABLE);

        let register_err = adapter
            .register_node(PetalsSwarmNode {
                peer_id: "peer-prod-1".to_string(),
                start_layer: 0,
                end_layer: 8,
            })
            .unwrap_err();
        assert_eq!(register_err.adapter, "PetalsFallbackAdapter");
        assert_eq!(register_err.status, UNAVAILABLE);
        assert!(adapter.nodes.is_empty());

        let forward_err = adapter
            .forward_pass("sess-prod", (0, 8), b"input_embeddings")
            .unwrap_err();
        assert_eq!(forward_err.adapter, "PetalsFallbackAdapter");
        assert_eq!(forward_err.status, UNAVAILABLE);

        // Default também deve operar fail-closed em produção.
        let default_adapter = PetalsFallbackAdapter::default();
        assert_eq!(default_adapter.status(), AdapterStatus::Unavailable);
        assert!(default_adapter
            .forward_pass("sess-default", (0, 4), b"payload")
            .is_err());
    }

    #[test]
    fn test_petals_forward_requires_explicit_synthetic_guard() {
        let mut adapter = PetalsFallbackAdapter::new_synthetic_test_only();
        assert_eq!(adapter.status(), AdapterStatus::SyntheticTestOnly);
        assert_eq!(adapter.status().as_str(), SYNTHETIC_TEST_ONLY);

        adapter
            .register_node(PetalsSwarmNode {
                peer_id: "peer-test-1".to_string(),
                start_layer: 0,
                end_layer: 8,
            })
            .unwrap();
        let exec = adapter
            .forward_pass("sess-test", (0, 8), b"input_embeddings")
            .unwrap();
        assert_eq!(exec.layer_range, (0, 8));
        assert_eq!(exec.status, AdapterStatus::SyntheticTestOnly);
        assert_ne!(exec.input_tensor_digest, exec.output_tensor_digest);
    }
}

use async_trait::async_trait;

use crate::config::Sp1ProverConfig;
use crate::types::{GuestRequest, Sp1Groth16Proof};
use crate::Sp1ProverError;

/// Abstração assíncrona de backend para geração de provas SP1 BN254 Groth16.
#[async_trait]
pub trait Sp1Groth16Backend: Send + Sync {
    /// Gera uma prova BN254 Groth16 de 256 bytes compatível com `ArkheZkVerifier.sol`.
    async fn prove_groth16(&self, request: GuestRequest)
        -> Result<Sp1Groth16Proof, Sp1ProverError>;

    /// Retorna o `programVKey` determinístico (32 bytes) do ELF configurado.
    fn program_vkey(&self) -> [u8; 32];
}

/// Stub fail-closed no workspace raiz para `Sp1Groth16Backend`.
///
/// O adaptador de produção baseado em `sp1-sdk::ProverClient` reside na crate
/// isolada `arkhe-sp1-sdk-backend` (`p2p/crates/common/arkhe-sp1-sdk-backend`),
/// mantendo `sp1-sdk` e suas dependências transitivas fora do `Cargo.lock` raiz.
pub struct Sp1SdkProverBackend {
    config: Sp1ProverConfig,
    elf_bytes: Vec<u8>,
    program_vkey: [u8; 32],
}

impl Sp1SdkProverBackend {
    /// Inicializa o stub validando o ELF e rejeitando `SP1_PROVER=mock`.
    pub fn new(config: Sp1ProverConfig, elf_bytes: Vec<u8>) -> Result<Self, Sp1ProverError> {
        if let Ok(sp1_env) = std::env::var("SP1_PROVER") {
            if sp1_env.trim().eq_ignore_ascii_case("mock") {
                return Err(Sp1ProverError::MockProverForbidden);
            }
        }
        if elf_bytes.is_empty() {
            return Err(Sp1ProverError::ElfRead {
                path: "<memory>".into(),
                reason: "ELF do guest zkVM está vazio".into(),
            });
        }

        let program_vkey = Self::derive_program_vkey(&config, &elf_bytes)?;
        Ok(Self {
            config,
            elf_bytes,
            program_vkey,
        })
    }

    /// Inicializa o stub lendo `ARKHE_ZKVM_GUEST_ELF_PATH` e `Sp1ProverConfig::from_env()`.
    pub fn from_env() -> Result<Self, Sp1ProverError> {
        let config = Sp1ProverConfig::from_env()?;
        let elf_bytes = config.load_guest_elf()?;
        Self::new(config, elf_bytes)
    }

    pub fn config(&self) -> &Sp1ProverConfig {
        &self.config
    }

    fn derive_program_vkey(
        _config: &Sp1ProverConfig,
        _elf_bytes: &[u8],
    ) -> Result<[u8; 32], Sp1ProverError> {
        Err(Sp1ProverError::SdkFeatureDisabled)
    }
}

#[async_trait]
impl Sp1Groth16Backend for Sp1SdkProverBackend {
    async fn prove_groth16(
        &self,
        request: GuestRequest,
    ) -> Result<Sp1Groth16Proof, Sp1ProverError> {
        let _ = (&self.config, &self.elf_bytes, request);
        Err(Sp1ProverError::SdkFeatureDisabled)
    }

    fn program_vkey(&self) -> [u8; 32] {
        self.program_vkey
    }
}

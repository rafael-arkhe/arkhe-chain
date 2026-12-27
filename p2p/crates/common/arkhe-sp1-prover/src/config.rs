use std::path::PathBuf;

use crate::Sp1ProverError;

/// Tamanho máximo aceito para o binário ELF `riscv32im-succinct-zkvm-elf` do guest SP1 (64 MiB).
pub const MAX_GUEST_ELF_BYTES: usize = 64 * 1024 * 1024;

/// Modo de execução do provador SP1 BN254 Groth16.
///
/// O modo simulado (`mock`) é intencionalmente ausente para impedir que builds
/// de produção aceitem provas Groth16 falsificadas ou não verificáveis on-chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sp1ProverMode {
    /// Offload remoto para a SP1 Prover Network (`SP1_PROVER=network`).
    Network,
    /// Provador GPU local acelerado por CUDA (`SP1_PROVER=cuda`).
    Cuda,
    /// Provador CPU local real (`SP1_PROVER=cpu`, uso restrito a ambientes com alta RAM).
    Cpu,
}

impl Sp1ProverMode {
    /// Interpreta a string de modo rejeitando explicitamente `mock` em produção.
    pub fn parse(raw: &str) -> Result<Self, Sp1ProverError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "network" | "prover-network" => Ok(Self::Network),
            "cuda" | "gpu" => Ok(Self::Cuda),
            "cpu" => Ok(Self::Cpu),
            "mock" => Err(Sp1ProverError::MockProverForbidden),
            other => Err(Sp1ProverError::InvalidProverMode(other.to_string())),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Network => "network",
            Self::Cuda => "cuda",
            Self::Cpu => "cpu",
        }
    }
}

/// Configuração do cliente provador SP1 para serviços P2P.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sp1ProverConfig {
    pub mode: Sp1ProverMode,
    /// Caminho para o binário ELF `riscv32im-succinct-zkvm-elf` compilado de `arkhe-zkvm-guest`.
    pub guest_elf_path: Option<PathBuf>,
    /// URL opcional do endpoint RPC da SP1 Prover Network.
    pub network_rpc_url: Option<String>,
    /// Capacidade máxima da fila de jobs assíncronos em segundo plano.
    pub queue_capacity: usize,
}

impl Default for Sp1ProverConfig {
    fn default() -> Self {
        Self {
            mode: Sp1ProverMode::Network,
            guest_elf_path: None,
            network_rpc_url: None,
            queue_capacity: 32,
        }
    }
}

impl Sp1ProverConfig {
    /// Constrói a configuração a partir de variáveis de ambiente, bloqueando
    /// `SP1_PROVER=mock` e `ARKHE_SP1_PROVER_MODE=mock` em produção.
    pub fn from_env() -> Result<Self, Sp1ProverError> {
        let raw_mode = std::env::var("ARKHE_SP1_PROVER_MODE")
            .or_else(|_| std::env::var("SP1_PROVER"))
            .unwrap_or_else(|_| "network".to_string());
        let mode = Sp1ProverMode::parse(&raw_mode)?;

        // Defesa em profundidade: mesmo se ARKHE_SP1_PROVER_MODE estiver definido,
        // rejeita caso SP1_PROVER esteja configurado como mock no ambiente do processo.
        if let Ok(sp1_env) = std::env::var("SP1_PROVER") {
            if sp1_env.trim().eq_ignore_ascii_case("mock") {
                return Err(Sp1ProverError::MockProverForbidden);
            }
        }

        let guest_elf_path = std::env::var("ARKHE_ZKVM_GUEST_ELF_PATH")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from);

        let network_rpc_url = std::env::var("SP1_NETWORK_RPC_URL")
            .ok()
            .filter(|v| !v.trim().is_empty());

        let queue_capacity = std::env::var("ARKHE_SP1_QUEUE_CAPACITY")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(32);

        Ok(Self {
            mode,
            guest_elf_path,
            network_rpc_url,
            queue_capacity,
        })
    }

    /// Carrega os bytes do ELF do guest a partir de `guest_elf_path`, rejeitando
    /// fail-closed arquivos acima de [`MAX_GUEST_ELF_BYTES`].
    pub fn load_guest_elf(&self) -> Result<Vec<u8>, Sp1ProverError> {
        use std::io::Read;

        let path = self
            .guest_elf_path
            .as_ref()
            .ok_or(Sp1ProverError::MissingGuestElfPath)?;
        let file = std::fs::File::open(path).map_err(|err| Sp1ProverError::ElfRead {
            path: path.display().to_string(),
            reason: err.to_string(),
        })?;
        let max_read = (MAX_GUEST_ELF_BYTES as u64).saturating_add(1);
        let mut raw = Vec::new();
        file.take(max_read)
            .read_to_end(&mut raw)
            .map_err(|err| Sp1ProverError::ElfRead {
                path: path.display().to_string(),
                reason: err.to_string(),
            })?;
        if raw.len() > MAX_GUEST_ELF_BYTES {
            return Err(Sp1ProverError::ElfRead {
                path: path.display().to_string(),
                reason: format!(
                    "FAIL_CLOSED: ELF do guest excede o limite de {MAX_GUEST_ELF_BYTES} bytes"
                ),
            });
        }
        Ok(raw)
    }
}

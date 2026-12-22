use arkhe_sp1_prover::{
    encode_guest_request_cbor, parse_vkey_hex, strip_sp1_proof_prefix, GuestRequest,
    Sp1Groth16Backend, Sp1Groth16Proof, Sp1ProverConfig, Sp1ProverError, Sp1ProverMode,
};
use async_trait::async_trait;
use sp1_sdk::{HashableKey, Prover, ProverClient, SP1Stdin};

/// Backend de produção isolado que encapsula `sp1-sdk::ProverClient` para gerar
/// provas BN254 Groth16 reais na SP1 Prover Network ou em GPU CUDA local.
pub struct Sp1SdkHostBackend {
    config: Sp1ProverConfig,
    elf_bytes: Vec<u8>,
    program_vkey: [u8; 32],
}

impl Sp1SdkHostBackend {
    /// Inicializa o backend validando o ELF e rejeitando `SP1_PROVER=mock`.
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

    /// Inicializa o backend lendo `ARKHE_ZKVM_GUEST_ELF_PATH` e `Sp1ProverConfig::from_env()`.
    pub fn from_env() -> Result<Self, Sp1ProverError> {
        let config = Sp1ProverConfig::from_env()?;
        let elf_bytes = config.load_guest_elf()?;
        Self::new(config, elf_bytes)
    }

    pub fn config(&self) -> &Sp1ProverConfig {
        &self.config
    }

    fn derive_program_vkey(
        config: &Sp1ProverConfig,
        elf_bytes: &[u8],
    ) -> Result<[u8; 32], Sp1ProverError> {
        let vk_hex = match config.mode {
            Sp1ProverMode::Network => {
                let mut builder = ProverClient::builder().network();
                if let Some(rpc_url) = &config.network_rpc_url {
                    builder = builder.rpc_url(rpc_url);
                }
                let client = builder.build();
                let (_pk, vk) = client.setup(elf_bytes);
                vk.bytes32()
            }
            Sp1ProverMode::Cuda => {
                let client = ProverClient::builder().cuda().build();
                let (_pk, vk) = client.setup(elf_bytes);
                vk.bytes32()
            }
            Sp1ProverMode::Cpu => {
                let client = ProverClient::builder().cpu().build();
                let (_pk, vk) = client.setup(elf_bytes);
                vk.bytes32()
            }
        };
        parse_vkey_hex(&vk_hex)
    }
}

#[async_trait]
impl Sp1Groth16Backend for Sp1SdkHostBackend {
    async fn prove_groth16(
        &self,
        request: GuestRequest,
    ) -> Result<Sp1Groth16Proof, Sp1ProverError> {
        let config = self.config.clone();
        let elf_bytes = self.elf_bytes.clone();
        let cbor_bytes = encode_guest_request_cbor(&request)?;

        tokio::task::spawn_blocking(move || {
            let mut stdin = SP1Stdin::new();
            stdin.write_vec(cbor_bytes);

            let (proof, vkey_hex) = match config.mode {
                Sp1ProverMode::Network => {
                    let mut builder = ProverClient::builder().network();
                    if let Some(rpc_url) = &config.network_rpc_url {
                        builder = builder.rpc_url(rpc_url);
                    }
                    let client = builder.build();
                    let (pk, vk) = client.setup(&elf_bytes);
                    let proof = client
                        .prove(&pk, &stdin)
                        .groth16()
                        .run()
                        .map_err(|err| Sp1ProverError::ProvingFailed(err.to_string()))?;
                    (proof, vk.bytes32())
                }
                Sp1ProverMode::Cuda => {
                    let client = ProverClient::builder().cuda().build();
                    let (pk, vk) = client.setup(&elf_bytes);
                    let proof = client
                        .prove(&pk, &stdin)
                        .groth16()
                        .run()
                        .map_err(|err| Sp1ProverError::ProvingFailed(err.to_string()))?;
                    (proof, vk.bytes32())
                }
                Sp1ProverMode::Cpu => {
                    let client = ProverClient::builder().cpu().build();
                    let (pk, vk) = client.setup(&elf_bytes);
                    let proof = client
                        .prove(&pk, &stdin)
                        .groth16()
                        .run()
                        .map_err(|err| Sp1ProverError::ProvingFailed(err.to_string()))?;
                    (proof, vk.bytes32())
                }
            };

            let program_vkey = parse_vkey_hex(&vkey_hex)?;
            let raw_proof = proof.bytes();
            let (proof_256, selector) = strip_sp1_proof_prefix(&raw_proof)?;

            Ok(Sp1Groth16Proof {
                program_vkey,
                public_values: proof.public_values.as_slice().to_vec(),
                proof_bytes: proof_256.to_vec(),
                sp1_verifier_selector: selector,
            })
        })
        .await
        .map_err(|err| Sp1ProverError::WorkerJoin(err.to_string()))?
    }

    fn program_vkey(&self) -> [u8; 32] {
        self.program_vkey
    }
}

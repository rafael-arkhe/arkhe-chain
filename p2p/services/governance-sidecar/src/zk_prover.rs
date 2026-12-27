//! Geração de provas BN254 Groth16 RISC Zero 3.1.0 em segundo plano para ratificação de quórum
//! BFT OpenCLAW no serviço `governance-sidecar`.

use std::sync::Arc;

use arkhe_openclaw::{QuorumCertificate, ValidatorSet};
pub use arkhe_zkvm_prover::RISC0_GROTH16_SELECTOR;
use arkhe_zkvm_prover::{
    guest_image_id, BftQuorumInput, EmbeddedZkvmProver, GuestBftVote, GuestQuorumCertificate,
    GuestValidatorSet, ProofOutput, ProverConfig, ProverError,
};
use async_trait::async_trait;
use tokio::task::JoinHandle;

/// Tamanho canônico da prova BN254 Groth16 bruta `(A, B, C)` em bytes.
pub const RISC0_RAW_GROTH16_PROOF_LEN: usize = 256;

/// Tamanho canônico do selo RISC Zero 3.1.0 aceito por `ArkheZkVerifier.sol`
/// (`0xe71e6620 || proof[256]`).
pub const RISC0_CANONICAL_SEAL_LEN: usize = 4 + RISC0_RAW_GROTH16_PROOF_LEN;

/// Variável de ambiente obrigatória com o `chain_id` EVM quando o provador estiver habilitado.
pub const ENV_EVM_CHAIN_ID: &str = "ARKHE_EVM_CHAIN_ID";

/// Variável de ambiente obrigatória com o endereço do contrato de governança EVM (20 bytes hex).
pub const ENV_GOVERNANCE_CONTRACT: &str = "ARKHE_GOVERNANCE_CONTRACT";

/// Valida fail-closed o selo canônico RISC Zero 3.1.0 de 260 bytes (`0xe71e6620 || proof[256]`).
pub fn validate_canonical_risc0_seal(proof_bytes: &[u8]) -> Result<&[u8], ProverError> {
    if proof_bytes.len() != RISC0_CANONICAL_SEAL_LEN {
        return Err(ProverError::ReceiptVerificationFailed(format!(
            "tamanho de selo RISC Zero inválido: esperado {} bytes, obtido {}",
            RISC0_CANONICAL_SEAL_LEN,
            proof_bytes.len()
        )));
    }
    if proof_bytes[..4] != RISC0_GROTH16_SELECTOR {
        return Err(ProverError::ReceiptVerificationFailed(format!(
            "seletor RISC Zero divergente: esperado 0x{}, obtido 0x{}",
            hex::encode(RISC0_GROTH16_SELECTOR),
            hex::encode(&proof_bytes[..4])
        )));
    }
    let raw_proof = &proof_bytes[4..];
    if raw_proof.iter().all(|&b| b == 0) {
        return Err(ProverError::ReceiptVerificationFailed(
            "selo Groth16 RISC Zero todo zerado é inválido".into(),
        ));
    }
    Ok(raw_proof)
}

/// Faz o parsing fail-closed de `ARKHE_EVM_CHAIN_ID` (inteiro positivo `u64` não-zero).
pub fn parse_evm_chain_id(raw: &str) -> Result<u64, ProverError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ProverError::InvalidConfig(format!(
            "{ENV_EVM_CHAIN_ID} não pode estar vazia"
        )));
    }
    let chain_id = trimmed.parse::<u64>().map_err(|_| {
        ProverError::InvalidConfig(format!(
            "{ENV_EVM_CHAIN_ID} inválido: '{trimmed}' (esperado inteiro u64 positivo)"
        ))
    })?;
    if chain_id == 0 {
        return Err(ProverError::InvalidConfig(format!(
            "{ENV_EVM_CHAIN_ID} deve ser diferente de zero"
        )));
    }
    Ok(chain_id)
}

/// Faz o parsing fail-closed de `ARKHE_GOVERNANCE_CONTRACT` (endereço EVM de 20 bytes não-zero).
pub fn parse_evm_address(raw: &str) -> Result<[u8; 20], ProverError> {
    let trimmed = raw.trim();
    let hex_body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex_body.len() != 40 {
        return Err(ProverError::InvalidConfig(format!(
            "{ENV_GOVERNANCE_CONTRACT} inválido: esperado endereço EVM de 20 bytes (40 caracteres hex), obtido {} caracteres",
            hex_body.len()
        )));
    }
    let decoded = hex::decode(hex_body).map_err(|err| {
        ProverError::InvalidConfig(format!(
            "{ENV_GOVERNANCE_CONTRACT} contém hexadecimal inválido: {err}"
        ))
    })?;
    let mut address = [0u8; 20];
    address.copy_from_slice(&decoded);
    if address == [0u8; 20] {
        return Err(ProverError::InvalidConfig(format!(
            "{ENV_GOVERNANCE_CONTRACT} não pode ser endereço zero (0x0000000000000000000000000000000000000000)"
        )));
    }
    Ok(address)
}

/// Lê e valida fail-closed `(ARKHE_EVM_CHAIN_ID, ARKHE_GOVERNANCE_CONTRACT)` do ambiente.
pub fn evm_domain_from_env() -> Result<(u64, [u8; 20]), ProverError> {
    let raw_chain_id = std::env::var(ENV_EVM_CHAIN_ID).map_err(|_| {
        ProverError::InvalidConfig(format!(
            "{ENV_EVM_CHAIN_ID} é obrigatório quando o provador RISC Zero está habilitado"
        ))
    })?;
    let raw_contract = std::env::var(ENV_GOVERNANCE_CONTRACT).map_err(|_| {
        ProverError::InvalidConfig(format!(
            "{ENV_GOVERNANCE_CONTRACT} é obrigatório quando o provador RISC Zero está habilitado"
        ))
    })?;
    Ok((
        parse_evm_chain_id(&raw_chain_id)?,
        parse_evm_address(&raw_contract)?,
    ))
}

/// Contrato unificado de backend de provas de quórum BFT OpenCLAW para o `governance-sidecar`,
/// emitindo selos canônicos RISC Zero 3.1.0 de 260 bytes (`0xe71e6620 || proof[256]`).
#[async_trait]
pub trait BftQuorumProofBackend: Send + Sync {
    /// Retorna o `image_id` determinístico do guest RISC Zero 3.1.0 (`programVKey` em `ArkheZkVerifier.sol`).
    fn image_id(&self) -> [u8; 32];

    /// Gera a prova BN254 Groth16 para um certificado de quórum BFT com selo canônico de 260 bytes.
    async fn prove_bft_quorum(&self, input: BftQuorumInput) -> Result<ProofOutput, ProverError>;
}

#[async_trait]
impl BftQuorumProofBackend for EmbeddedZkvmProver {
    fn image_id(&self) -> [u8; 32] {
        guest_image_id()
    }

    async fn prove_bft_quorum(&self, input: BftQuorumInput) -> Result<ProofOutput, ProverError> {
        let output = EmbeddedZkvmProver::prove_bft_quorum(self, input).await?;
        validate_canonical_risc0_seal(&output.proof_bytes)?;
        Ok(output)
    }
}

/// Constrói um [`BftQuorumInput`] para o guest RISC Zero 3.1.0 a partir de um [`ValidatorSet`]
/// e de um [`QuorumCertificate`] do `arkhe-openclaw`, validando fail-closed o domínio EVM.
pub fn bft_quorum_from_openclaw(
    evm_chain_id: u64,
    governance_contract: [u8; 20],
    validator_set: &ValidatorSet,
    certificate: &QuorumCertificate,
) -> Result<BftQuorumInput, ProverError> {
    if evm_chain_id == 0 {
        return Err(ProverError::InvalidConfig(
            "evm_chain_id não pode ser zero para prova de quórum BFT".into(),
        ));
    }
    if governance_contract == [0u8; 20] {
        return Err(ProverError::InvalidConfig(
            "governance_contract não pode ser endereço zero (0x00..00)".into(),
        ));
    }

    let validator_set_hash = *validator_set.validator_set_hash().as_bytes();
    let guest_vs = GuestValidatorSet {
        chain_id: validator_set.chain_id().to_string(),
        epoch: validator_set.epoch(),
        byzantine_nodes: validator_set.byzantine_nodes(),
        validators: validator_set.validators().clone(),
        validator_set_hash,
    };

    let votes = certificate
        .votes
        .iter()
        .map(|vote| GuestBftVote {
            chain_id: vote.chain_id.clone(),
            epoch: vote.epoch,
            validator_set_hash: *vote.validator_set_hash.as_bytes(),
            voter_id: vote.voter_id.clone(),
            proposal_id: *vote.proposal_id.as_bytes(),
            approve: vote.approve,
            round: vote.round,
            signature: vote.signature.clone(),
        })
        .collect();

    let guest_cert = GuestQuorumCertificate {
        chain_id: certificate.chain_id.clone(),
        epoch: certificate.epoch,
        validator_set_hash: *certificate.validator_set_hash.as_bytes(),
        proposal_id: *certificate.proposal_id.as_bytes(),
        round: certificate.round,
        approve: certificate.approve,
        votes,
        certificate_hash: *certificate.certificate_hash.as_bytes(),
    };

    Ok(BftQuorumInput {
        evm_chain_id,
        governance_contract,
        expected_validator_set_hash: validator_set_hash,
        expected_epoch: validator_set.epoch(),
        validator_set: guest_vs,
        certificate: guest_cert,
    })
}

/// Despachante assíncrono de provas RISC Zero 3.1.0 BN254 Groth16 para ratificação de quórum
/// BFT OpenCLAW no serviço `governance-sidecar`.
#[derive(Clone)]
pub struct BftQuorumProofDispatcher {
    backend: Arc<dyn BftQuorumProofBackend>,
    evm_chain_id: u64,
    governance_contract: [u8; 20],
}

impl BftQuorumProofDispatcher {
    /// Constrói um despachante validando fail-closed o domínio EVM (`evm_chain_id` e `governance_contract`).
    pub fn new(
        backend: Arc<dyn BftQuorumProofBackend>,
        evm_chain_id: u64,
        governance_contract: [u8; 20],
    ) -> Result<Self, ProverError> {
        if evm_chain_id == 0 {
            return Err(ProverError::InvalidConfig(
                "evm_chain_id não pode ser zero para BftQuorumProofDispatcher".into(),
            ));
        }
        if governance_contract == [0u8; 20] {
            return Err(ProverError::InvalidConfig(
                "governance_contract não pode ser endereço zero (0x00..00)".into(),
            ));
        }
        Ok(Self {
            backend,
            evm_chain_id,
            governance_contract,
        })
    }

    /// Constrói um despachante exigindo `ARKHE_EVM_CHAIN_ID`, `ARKHE_GOVERNANCE_CONTRACT` e
    /// `ProverConfig::from_env()` válidos (fail-closed).
    pub fn from_env() -> Result<Self, ProverError> {
        let (evm_chain_id, governance_contract) = evm_domain_from_env()?;
        let prover = prover_from_env()?;
        Self::new(Arc::new(prover), evm_chain_id, governance_contract)
    }

    /// Inicializa o despachante a partir das variáveis de ambiente quando o provador estiver
    /// explicitamente habilitado (`ARKHE_ZKVM_PROVER_BACKEND`, `BONSAI_API_URL`,
    /// `ARKHE_EVM_CHAIN_ID` ou `ARKHE_GOVERNANCE_CONTRACT` definidas).
    ///
    /// Se qualquer variável de provador estiver presente, `ARKHE_EVM_CHAIN_ID` e
    /// `ARKHE_GOVERNANCE_CONTRACT` são obrigatórias e validadas fail-closed (sem fallback
    /// para `chain_id = 1` ou `[0u8; 20]`).
    pub fn try_from_env() -> Result<Option<Self>, ProverError> {
        let any_prover_var_set = [
            "ARKHE_ZKVM_PROVER_BACKEND",
            "BONSAI_API_URL",
            ENV_EVM_CHAIN_ID,
            ENV_GOVERNANCE_CONTRACT,
        ]
        .iter()
        .any(|var| std::env::var_os(var).is_some());

        if !any_prover_var_set {
            return Ok(None);
        }
        Self::from_env().map(Some)
    }

    /// Retorna o `image_id` determinístico do guest RISC Zero 3.1.0 (`programVKey` em `ArkheZkVerifier.sol`).
    pub fn image_id(&self) -> [u8; 32] {
        self.backend.image_id()
    }

    /// Retorna o `evm_chain_id` configurado neste despachante.
    pub fn evm_chain_id(&self) -> u64 {
        self.evm_chain_id
    }

    /// Retorna o endereço do contrato de governança EVM configurado neste despachante.
    pub fn governance_contract(&self) -> [u8; 20] {
        self.governance_contract
    }

    /// Submete e aguarda a prova RISC Zero 3.1.0 BN254 Groth16 validando fail-closed o selo
    /// canônico de 260 bytes (`0xe71e6620 || proof[256]`) e o `image_id`.
    pub async fn prove_quorum_certificate(
        &self,
        validator_set: &ValidatorSet,
        certificate: &QuorumCertificate,
    ) -> Result<ProofOutput, ProverError> {
        let input = bft_quorum_from_openclaw(
            self.evm_chain_id,
            self.governance_contract,
            validator_set,
            certificate,
        )?;
        let output = self.backend.prove_bft_quorum(input).await?;
        validate_canonical_risc0_seal(&output.proof_bytes)?;
        let expected_image_id = self.backend.image_id();
        if output.image_id != expected_image_id {
            return Err(ProverError::ReceiptVerificationFailed(format!(
                "image_id divergente: esperado 0x{}, obtido 0x{}",
                hex::encode(expected_image_id),
                hex::encode(output.image_id)
            )));
        }
        Ok(output)
    }

    /// Inicia tarefa Tokio em segundo plano para provar um certificado de quórum BFT OpenCLAW.
    pub fn spawn_quorum_certificate_proof(
        &self,
        validator_set: &ValidatorSet,
        certificate: &QuorumCertificate,
    ) -> Result<JoinHandle<Result<ProofOutput, ProverError>>, ProverError> {
        let input = bft_quorum_from_openclaw(
            self.evm_chain_id,
            self.governance_contract,
            validator_set,
            certificate,
        )?;
        Ok(spawn_bft_quorum_proof_backend_task(
            Arc::clone(&self.backend),
            input,
        ))
    }
}

/// Constrói um provador embutido RISC Zero configurado a partir de variáveis de ambiente.
pub fn prover_from_env() -> Result<EmbeddedZkvmProver, ProverError> {
    EmbeddedZkvmProver::new(ProverConfig::from_env()?)
}

/// Inicia tarefa Tokio em segundo plano para provar um `BftQuorumInput` via `EmbeddedZkvmProver`.
pub fn spawn_bft_quorum_proof_task(
    prover: EmbeddedZkvmProver,
    input: BftQuorumInput,
) -> JoinHandle<Result<ProofOutput, ProverError>> {
    spawn_bft_quorum_proof_backend_task(Arc::new(prover), input)
}

/// Inicia tarefa Tokio em segundo plano para provar um `BftQuorumInput` por meio
/// de qualquer implementação de [`BftQuorumProofBackend`], validando fail-closed o selo de 260 bytes.
pub fn spawn_bft_quorum_proof_backend_task(
    backend: Arc<dyn BftQuorumProofBackend>,
    input: BftQuorumInput,
) -> JoinHandle<Result<ProofOutput, ProverError>> {
    tokio::spawn(async move {
        let output = backend.prove_bft_quorum(input).await?;
        validate_canonical_risc0_seal(&output.proof_bytes)?;
        Ok(output)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_openclaw::BftVote;
    use arkhe_zkvm_prover::{encode_canonical_risc0_seal, sha256_bytes, PINNED_GUEST_IMAGE_ID};
    use ed25519_dalek::SigningKey;

    struct StubRisc0BftBackend {
        selector: [u8; 4],
    }

    #[async_trait]
    impl BftQuorumProofBackend for StubRisc0BftBackend {
        fn image_id(&self) -> [u8; 32] {
            PINNED_GUEST_IMAGE_ID
        }

        async fn prove_bft_quorum(
            &self,
            _input: BftQuorumInput,
        ) -> Result<ProofOutput, ProverError> {
            let raw_seal = vec![0x66u8; RISC0_RAW_GROTH16_PROOF_LEN];
            let proof_bytes = encode_canonical_risc0_seal(self.selector, &raw_seal);
            let public_values = vec![0x22u8; 384];
            let journal_digest = sha256_bytes(&public_values);
            Ok(ProofOutput {
                image_id: self.image_id(),
                public_values,
                proof_bytes,
                raw_seal,
                journal_digest,
            })
        }
    }

    fn build_sample_quorum() -> (ValidatorSet, QuorumCertificate) {
        let mut keys = Vec::new();
        let mut validators = Vec::new();
        for i in 1..=4u8 {
            let id = format!("validator-{i}");
            let sk = SigningKey::from_bytes(&[i * 19; 32]);
            validators.push((id.clone(), sk.verifying_key()));
            keys.push((id, sk));
        }
        let vs = ValidatorSet::new("arkhe-testnet-1", 1, validators, 1).expect("validator set");
        let proposal_id = arkhe_core::hash_blake3(b"proposal-risc0");

        let mut votes = Vec::new();
        for (id, sk) in keys.iter().take(3) {
            let vote = BftVote::new_signed(&vs, id.clone(), proposal_id, true, 1, sk)
                .expect("signed vote");
            votes.push(vote);
        }
        let cert = QuorumCertificate {
            chain_id: vs.chain_id().to_string(),
            epoch: vs.epoch(),
            validator_set_hash: vs.validator_set_hash(),
            proposal_id,
            round: 1,
            approve: true,
            votes,
            certificate_hash: arkhe_core::hash_blake3(b"qc-hash"),
        };
        (vs, cert)
    }

    #[tokio::test]
    async fn bft_quorum_dispatcher_emits_risc0_selector_and_rejects_zero_contract() {
        let (vs, cert) = build_sample_quorum();

        // 1. Contrato zero ([0u8; 20]) e chain_id zero devem ser rejeitados fail-closed.
        let zero_contract_err = BftQuorumProofDispatcher::new(
            Arc::new(StubRisc0BftBackend {
                selector: RISC0_GROTH16_SELECTOR,
            }),
            31_337,
            [0u8; 20],
        )
        .err()
        .expect("contrato zero deve ser rejeitado fail-closed");
        assert!(matches!(zero_contract_err, ProverError::InvalidConfig(_)));

        let zero_chain_err = BftQuorumProofDispatcher::new(
            Arc::new(StubRisc0BftBackend {
                selector: RISC0_GROTH16_SELECTOR,
            }),
            0,
            [0x11u8; 20],
        )
        .err()
        .expect("chain_id zero deve ser rejeitado fail-closed");
        assert!(matches!(zero_chain_err, ProverError::InvalidConfig(_)));

        assert!(parse_evm_address("0x0000000000000000000000000000000000000000").is_err());
        assert!(parse_evm_address("0x1234").is_err());
        assert!(parse_evm_chain_id("0").is_err());
        assert_eq!(parse_evm_chain_id("421614").expect("chain_id"), 421_614);
        let parsed_addr =
            parse_evm_address("0x1111111111111111111111111111111111111111").expect("addr");
        assert_eq!(parsed_addr, [0x11u8; 20]);

        // 2. Despachante canônico RISC Zero 3.1.0 emite selo de 260 bytes com 0xe71e6620 e PINNED_GUEST_IMAGE_ID.
        let dispatcher = BftQuorumProofDispatcher::new(
            Arc::new(StubRisc0BftBackend {
                selector: RISC0_GROTH16_SELECTOR,
            }),
            421_614,
            parsed_addr,
        )
        .expect("dispatcher válido");
        assert_eq!(dispatcher.image_id(), PINNED_GUEST_IMAGE_ID);
        assert_eq!(dispatcher.evm_chain_id(), 421_614);
        assert_eq!(dispatcher.governance_contract(), parsed_addr);

        let proof = dispatcher
            .prove_quorum_certificate(&vs, &cert)
            .await
            .expect("prova RISC Zero válida");
        assert_eq!(proof.proof_bytes.len(), RISC0_CANONICAL_SEAL_LEN);
        assert_eq!(&proof.proof_bytes[..4], &[0xe7, 0x1e, 0x66, 0x20]);
        assert_eq!(proof.image_id, PINNED_GUEST_IMAGE_ID);

        let bg_proof = dispatcher
            .spawn_quorum_certificate_proof(&vs, &cert)
            .expect("spawn")
            .await
            .expect("join")
            .expect("prova em segundo plano");
        assert_eq!(&bg_proof.proof_bytes[..4], &RISC0_GROTH16_SELECTOR);

        // Verifica alinhamento direto contra contracts/p2p/ArkheZkVerifier.sol.
        let verifier_sol = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../contracts/p2p/ArkheZkVerifier.sol"
        ))
        .expect("contracts/p2p/ArkheZkVerifier.sol deve existir no repositório");
        assert!(
            verifier_sol.contains("0xe71e6620"),
            "ArkheZkVerifier.sol deve fixar o seletor RISC Zero 3.1.0 0xe71e6620"
        );

        // 3. Seletor SP1 legado (0xa4594c59) e selos zerados/truncados devem falhar closed.
        let legacy_dispatcher = BftQuorumProofDispatcher::new(
            Arc::new(StubRisc0BftBackend {
                selector: [0xa4, 0x59, 0x4c, 0x59],
            }),
            421_614,
            parsed_addr,
        )
        .expect("dispatcher negativo");
        let err = legacy_dispatcher
            .prove_quorum_certificate(&vs, &cert)
            .await
            .expect_err("seletor SP1 legado deve ser rejeitado fail-closed");
        assert!(matches!(err, ProverError::ReceiptVerificationFailed(_)));

        let zero_seal = encode_canonical_risc0_seal(
            RISC0_GROTH16_SELECTOR,
            &[0u8; RISC0_RAW_GROTH16_PROOF_LEN],
        );
        assert!(validate_canonical_risc0_seal(&zero_seal).is_err());
        assert!(validate_canonical_risc0_seal(&[0x66u8; RISC0_RAW_GROTH16_PROOF_LEN]).is_err());
    }
}

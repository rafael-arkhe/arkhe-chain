use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use arkhe_afir::verifier::{
    AfirReplayGuard, AfirVerifier, ReplayPolicy, VerificationError as AfirVerificationError,
};
use arkhe_afir::AfirReceipt;
use arkhe_core::Digest32;
use arkhe_crypto::MlDsa65PublicKey;
use arkhe_spice::{
    InferenceChain, TeeQuote, TeeQuoteVerifier, TeeVerificationError, TeeVerifierBackend,
    VerifiedTeeAttestation, ZkmlError, ZkmlProof, ZkmlVerifier,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProvenanceRoute {
    /// Default path: Post-quantum ML-DSA-65, TEE-free, ~0.785ms overhead
    AfirDefault,
    /// Accelerated path with hardware Intel TDX attestation
    TeeAccelerated,
    /// High-assurance selective path with ZKML
    ZkmlCertified,
    /// Mandatory composite path for critical inferences: requires BOTH Intel TDX AND real ZKML SNARK
    DualTeeZkml,
}

/// Typed attestation proof submitted to [`SemanticInferenceRouter::route_inference`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttestationProof {
    Afir(AfirReceipt),
    Tee(TeeQuote),
    Zkml(ZkmlProof),
    DualTeeZkml {
        tee_quote: TeeQuote,
        zkml_proof: ZkmlProof,
    },
}

/// Verified proof artifact attached to [`RoutedInferenceEnvelope`] for downstream audit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerifiedProofArtifact {
    Afir(AfirReceipt),
    Tee(Box<VerifiedTeeAttestation>),
    Zkml(ZkmlProof),
    DualTeeZkml {
        tee: Box<VerifiedTeeAttestation>,
        zkml: ZkmlProof,
    },
}

impl VerifiedProofArtifact {
    /// Retorna a rota de proveniência correspondente ao artefato verificado.
    pub fn route(&self) -> ProvenanceRoute {
        match self {
            Self::Afir(_) => ProvenanceRoute::AfirDefault,
            Self::Tee(_) => ProvenanceRoute::TeeAccelerated,
            Self::Zkml(_) => ProvenanceRoute::ZkmlCertified,
            Self::DualTeeZkml { .. } => ProvenanceRoute::DualTeeZkml,
        }
    }

    /// Indica se o artefato está vinculado à raiz candidata `inference_root` da `InferenceChain`.
    pub fn is_root_bound(&self) -> bool {
        matches!(
            self,
            Self::Afir(_) | Self::Tee(_) | Self::DualTeeZkml { .. }
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RoutedInferenceEnvelope {
    pub route: ProvenanceRoute,
    pub session_id: String,
    pub inference_root: Digest32,
    pub proof: VerifiedProofArtifact,
}

/// Fail-closed errors returned when proof verification or binding checks fail.
#[derive(Debug, Error)]
pub enum RoutingError {
    #[error("Falha na verificação do recibo AFiR: {0}")]
    AfirVerification(#[from] AfirVerificationError),

    #[error("Divergência de vínculo no recibo AFiR em `{field}`: esperado {expected}, recebido {actual}")]
    AfirBindingMismatch {
        field: &'static str,
        expected: String,
        actual: String,
    },

    #[error("Falha na verificação da cotação TEE: {0}")]
    TeeVerification(#[from] TeeVerificationError),

    #[error("Falha na verificação da prova ZKML: {0}")]
    ZkmlVerification(#[from] ZkmlError),

    #[error("Inferências críticas exigem a rota composta DualTeeZkml (TEE + ZKML); prova de camada única rejeitada")]
    CriticalRouteRequiresDualProof,

    #[error("Cabeça da InferenceChain desatualizada durante a verificação: tamanho esperado {expected_len}, tamanho atual {actual_len}")]
    StaleChainHead {
        expected_len: usize,
        actual_len: usize,
    },

    #[error("Conflito otimista na InferenceChain: comprimento esperado {expected_chain_len}, comprimento atual {actual_chain_len}")]
    StaleChainLength {
        expected_chain_len: usize,
        actual_chain_len: usize,
    },
}

/// Snapshot leve de estado e verificadores compartilhados capturado na fase 1
/// para executar verificação assíncrona sem reter bloqueio sobre [`SemanticInferenceRouter`].
#[derive(Clone)]
pub struct PreparedVerification {
    expected_chain_len: usize,
    candidate_root: Digest32,
    tee_verifier: Arc<dyn TeeVerifierBackend>,
    zkml_verifier: Arc<ZkmlVerifier>,
    trusted_afir_keys: Arc<[MlDsa65PublicKey]>,
}

impl PreparedVerification {
    /// Retorna o comprimento esperado da `InferenceChain` no momento da preparação.
    pub fn expected_chain_len(&self) -> usize {
        self.expected_chain_len
    }

    /// Retorna a raiz candidata `inference_root` calculada no momento da preparação.
    pub fn candidate_root(&self) -> Digest32 {
        self.candidate_root
    }
}

/// Resultado da fase 1 de verificação pronto para confirmação atômica via
/// [`SemanticInferenceRouter::commit_verified`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedInference {
    route: ProvenanceRoute,
    session_id: String,
    proof: VerifiedProofArtifact,
}

impl VerifiedInference {
    /// Retorna a rota de proveniência validada.
    pub fn route(&self) -> &ProvenanceRoute {
        &self.route
    }

    /// Retorna o identificador da sessão validada.
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Retorna o artefato de prova verificado pronto para auditoria.
    pub fn proof(&self) -> &VerifiedProofArtifact {
        &self.proof
    }
}

/// Contexto clonável e livre de bloqueios para verificação concorrente de provas TEE, ZKML e AFiR.
#[derive(Clone)]
pub struct VerificationContext {
    tee_verifier: Arc<dyn TeeVerifierBackend>,
    zkml_verifier: Arc<ZkmlVerifier>,
    trusted_afir_keys: Arc<[MlDsa65PublicKey]>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl VerificationContext {
    /// Retorna o instante atual em segundos Unix segundo o relógio configurado.
    pub fn now_secs(&self) -> u64 {
        (self.clock)()
    }

    /// Verifica assinatura offline e vínculos de campos de um recibo AFiR sem mutar o `AfirReplayGuard`.
    pub fn verify_afir_offline_and_bindings(
        &self,
        receipt: &AfirReceipt,
        session_id: &str,
        input_digest: &Digest32,
        output_digest: &Digest32,
        candidate_root: &Digest32,
    ) -> Result<(), RoutingError> {
        verify_afir_stateless(
            receipt,
            &self.trusted_afir_keys,
            session_id,
            input_digest,
            output_digest,
            candidate_root,
        )
    }

    /// Executa a verificação assíncrona livre de bloqueios para qualquer [`AttestationProof`].
    /// Para [`AttestationProof::DualTeeZkml`], executa TEE e ZKML (`spawn_blocking`) concorrentemente.
    pub async fn verify_proof_async(
        &self,
        session_id: &str,
        input_digest: Digest32,
        output_digest: Digest32,
        candidate_root: Digest32,
        proof: AttestationProof,
    ) -> Result<VerifiedProofArtifact, RoutingError> {
        match proof {
            AttestationProof::Afir(receipt) => {
                self.verify_afir_offline_and_bindings(
                    &receipt,
                    session_id,
                    &input_digest,
                    &output_digest,
                    &candidate_root,
                )?;
                Ok(VerifiedProofArtifact::Afir(receipt))
            }
            AttestationProof::Tee(quote) => {
                let verified = self
                    .tee_verifier
                    .verify_quote_async(&quote, &candidate_root)
                    .await?;
                Ok(VerifiedProofArtifact::Tee(Box::new(verified)))
            }
            AttestationProof::Zkml(zkml_proof) => {
                let verifier = Arc::clone(&self.zkml_verifier);
                let proof_clone = zkml_proof.clone();
                tokio::task::spawn_blocking(move || {
                    verifier.verify(&proof_clone, &input_digest, &output_digest)
                })
                .await
                .map_err(|e| {
                    RoutingError::ZkmlVerification(ZkmlError::VerificationFailed {
                        reason: format!("tarefa ZKML cancelada: {e}"),
                    })
                })??;
                Ok(VerifiedProofArtifact::Zkml(zkml_proof))
            }
            AttestationProof::DualTeeZkml {
                tee_quote,
                zkml_proof,
            } => {
                let tee_fut = async {
                    self.tee_verifier
                        .verify_quote_async(&tee_quote, &candidate_root)
                        .await
                        .map_err(RoutingError::from)
                };

                let verifier = Arc::clone(&self.zkml_verifier);
                let proof_clone = zkml_proof.clone();
                let zkml_fut = async move {
                    tokio::task::spawn_blocking(move || {
                        verifier.verify(&proof_clone, &input_digest, &output_digest)
                    })
                    .await
                    .map_err(|e| {
                        RoutingError::ZkmlVerification(ZkmlError::VerificationFailed {
                            reason: format!("tarefa ZKML cancelada: {e}"),
                        })
                    })?
                    .map_err(RoutingError::from)
                };

                let (verified_tee, ()) = tokio::try_join!(tee_fut, zkml_fut)?;
                Ok(VerifiedProofArtifact::DualTeeZkml {
                    tee: Box::new(verified_tee),
                    zkml: zkml_proof,
                })
            }
        }
    }
}

struct RouterState {
    chain: InferenceChain,
    replay_guard: Option<AfirReplayGuard>,
}

pub struct SemanticInferenceRouter {
    tee_verifier: Arc<dyn TeeVerifierBackend>,
    zkml_verifier: Arc<ZkmlVerifier>,
    trusted_afir_keys: Arc<[MlDsa65PublicKey]>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    state: RwLock<RouterState>,
}

fn verify_afir_stateless(
    receipt: &AfirReceipt,
    trusted_afir_keys: &[MlDsa65PublicKey],
    session_id: &str,
    input_digest: &Digest32,
    output_digest: &Digest32,
    candidate_root: &Digest32,
) -> Result<(), RoutingError> {
    AfirVerifier::verify_offline(receipt, trusted_afir_keys)?;

    if receipt.session_id != session_id {
        return Err(RoutingError::AfirBindingMismatch {
            field: "session_id",
            expected: session_id.to_string(),
            actual: receipt.session_id.clone(),
        });
    }
    if receipt.input_digest != *input_digest {
        return Err(RoutingError::AfirBindingMismatch {
            field: "input_digest",
            expected: format!("{input_digest:?}"),
            actual: format!("{:?}", receipt.input_digest),
        });
    }
    if receipt.output_digest != *output_digest {
        return Err(RoutingError::AfirBindingMismatch {
            field: "output_digest",
            expected: format!("{output_digest:?}"),
            actual: format!("{:?}", receipt.output_digest),
        });
    }
    if receipt.inference_root != *candidate_root {
        return Err(RoutingError::AfirBindingMismatch {
            field: "inference_root",
            expected: format!("{candidate_root:?}"),
            actual: format!("{:?}", receipt.inference_root),
        });
    }
    Ok(())
}

fn system_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl SemanticInferenceRouter {
    fn new_state() -> RwLock<RouterState> {
        RwLock::new(RouterState {
            chain: InferenceChain::new(),
            replay_guard: None,
        })
    }

    fn read_state(&self) -> RwLockReadGuard<'_, RouterState> {
        self.state
            .read()
            .expect("trava de leitura do estado do roteador envenenada")
    }

    fn write_state(&self) -> RwLockWriteGuard<'_, RouterState> {
        self.state
            .write()
            .expect("trava de escrita do estado do roteador envenenada")
    }

    pub fn new() -> Self {
        Self {
            tee_verifier: Arc::new(TeeQuoteVerifier::strict_default()),
            zkml_verifier: Arc::new(ZkmlVerifier::new()),
            trusted_afir_keys: Arc::from([]),
            clock: Arc::new(system_unix_secs),
            state: Self::new_state(),
        }
    }

    /// Cria um roteador configurado com verificação estrita Intel TDX e o backend real RISC0-STARK
    /// fixado em `allowed_image_ids` (uma lista vazia falha de forma fechada).
    #[cfg(feature = "zkml-risc0")]
    pub fn with_risc0_stark(
        tee_verifier: impl TeeVerifierBackend + 'static,
        allowed_image_ids: Vec<Digest32>,
    ) -> Self {
        Self {
            tee_verifier: Arc::new(tee_verifier),
            zkml_verifier: Arc::new(ZkmlVerifier::risc0_stark(allowed_image_ids)),
            trusted_afir_keys: Arc::from([]),
            clock: Arc::new(system_unix_secs),
            state: Self::new_state(),
        }
    }

    pub fn with_verifiers(tee_verifier: TeeQuoteVerifier, zkml_verifier: ZkmlVerifier) -> Self {
        Self {
            tee_verifier: Arc::new(tee_verifier),
            zkml_verifier: Arc::new(zkml_verifier),
            trusted_afir_keys: Arc::from([]),
            clock: Arc::new(system_unix_secs),
            state: Self::new_state(),
        }
    }

    pub fn with_backends(
        tee_verifier: impl TeeVerifierBackend + 'static,
        zkml_verifier: ZkmlVerifier,
    ) -> Self {
        Self {
            tee_verifier: Arc::new(tee_verifier),
            zkml_verifier: Arc::new(zkml_verifier),
            trusted_afir_keys: Arc::from([]),
            clock: Arc::new(system_unix_secs),
            state: Self::new_state(),
        }
    }

    pub fn with_trusted_afir_keys(mut self, trusted_afir_keys: Vec<MlDsa65PublicKey>) -> Self {
        self.trusted_afir_keys = Arc::from(trusted_afir_keys);
        self
    }

    /// Habilita proteção contra replay e validação de janela temporal para recibos AFiR.
    pub fn with_replay_policy(mut self, policy: ReplayPolicy) -> Self {
        self.state
            .get_mut()
            .expect("trava do estado do roteador envenenada")
            .replay_guard = Some(AfirReplayGuard::new(policy));
        self
    }

    /// Habilita proteção contra replay usando uma fonte de relógio determinística (ideal para testes e auditoria).
    pub fn with_replay_policy_and_clock(
        mut self,
        policy: ReplayPolicy,
        clock: impl Fn() -> u64 + Send + Sync + 'static,
    ) -> Self {
        self.state
            .get_mut()
            .expect("trava do estado do roteador envenenada")
            .replay_guard = Some(AfirReplayGuard::new(policy));
        self.clock = Arc::new(clock);
        self
    }

    /// Retorna um [`VerificationContext`] clonável contendo os verificadores e relógio configurados.
    pub fn verification_context(&self) -> VerificationContext {
        VerificationContext {
            tee_verifier: Arc::clone(&self.tee_verifier),
            zkml_verifier: Arc::clone(&self.zkml_verifier),
            trusted_afir_keys: Arc::clone(&self.trusted_afir_keys),
            clock: Arc::clone(&self.clock),
        }
    }

    /// Computes the candidate `inference_root` for the next step without mutating
    /// the underlying [`InferenceChain`].
    pub fn preview_next_root(&self, input_digest: Digest32, output_digest: Digest32) -> Digest32 {
        self.read_state()
            .chain
            .preview_append_root(input_digest, output_digest)
    }

    /// Calcula atomicamente a raiz candidata `inference_root` e o tamanho atual da cadeia
    /// sob a mesma trava compartilhada de leitura.
    pub fn preview_next_root_with_len(
        &self,
        input_digest: Digest32,
        output_digest: Digest32,
    ) -> (Digest32, usize) {
        let state = self.read_state();
        (
            state.chain.preview_append_root(input_digest, output_digest),
            state.chain.len(),
        )
    }

    /// Captura um snapshot leve contendo `expected_chain_len`, `candidate_root` e alças `Arc`
    /// clonadas dos verificadores para executar a fase 1 de verificação sem reter bloqueios.
    pub fn prepare_verification(
        &self,
        input_digest: Digest32,
        output_digest: Digest32,
    ) -> PreparedVerification {
        let (expected_chain_len, candidate_root) =
            self.snapshot_candidate_root(input_digest, output_digest);
        PreparedVerification {
            expected_chain_len,
            candidate_root,
            tee_verifier: Arc::clone(&self.tee_verifier),
            zkml_verifier: Arc::clone(&self.zkml_verifier),
            trusted_afir_keys: Arc::clone(&self.trusted_afir_keys),
        }
    }

    /// Confirma atomicamente uma inferência já verificada pela fase 1 ([`verify_prepared_async`]).
    ///
    /// Provas vinculadas à raiz (`Afir`, `Tee` e `DualTeeZkml`) falham fechadas com
    /// [`RoutingError::StaleChainHead`] se o comprimento da `InferenceChain` tiver mudado desde
    /// [`Self::prepare_verification`], sem mutar a cadeia nem o `replay_guard`.
    pub fn commit_verified(
        &self,
        expected_chain_len: usize,
        input_digest: Digest32,
        output_digest: Digest32,
        verified: VerifiedInference,
    ) -> Result<RoutedInferenceEnvelope, RoutingError> {
        let is_root_bound = verified.proof.is_root_bound();
        let mut state = self.write_state();

        if is_root_bound && state.chain.len() != expected_chain_len {
            return Err(RoutingError::StaleChainHead {
                expected_len: expected_chain_len,
                actual_len: state.chain.len(),
            });
        }

        if let VerifiedProofArtifact::Afir(ref receipt) = verified.proof {
            if let Some(ref mut guard) = state.replay_guard {
                let now_secs = (self.clock)();
                guard.check_and_record(receipt, now_secs)?;
            }
        }

        let committed_root = state.chain.append_step(input_digest, output_digest);

        Ok(RoutedInferenceEnvelope {
            route: verified.route,
            session_id: verified.session_id,
            inference_root: committed_root,
            proof: verified.proof,
        })
    }

    /// Efetiva atomicamente um artefato previamente verificado via [`VerificationContext`].
    ///
    /// Provas vinculadas à raiz falham de forma fechada com [`RoutingError::StaleChainLength`]
    /// caso a cadeia tenha avançado desde `expected_chain_len`.
    pub fn commit_verified_artifact(
        &self,
        session_id: &str,
        input_digest: Digest32,
        output_digest: Digest32,
        expected_chain_len: usize,
        artifact: VerifiedProofArtifact,
    ) -> Result<RoutedInferenceEnvelope, RoutingError> {
        let mut state = self.write_state();

        if artifact.is_root_bound() && state.chain.len() != expected_chain_len {
            return Err(RoutingError::StaleChainLength {
                expected_chain_len,
                actual_chain_len: state.chain.len(),
            });
        }

        if let VerifiedProofArtifact::Afir(ref receipt) = artifact {
            if let Some(ref mut guard) = state.replay_guard {
                let now_secs = (self.clock)();
                guard.check_and_record(receipt, now_secs)?;
            }
        }

        let route = artifact.route();
        let committed_root = state.chain.append_step(input_digest, output_digest);

        Ok(RoutedInferenceEnvelope {
            route,
            session_id: session_id.to_string(),
            inference_root: committed_root,
            proof: artifact,
        })
    }

    fn snapshot_candidate_root(
        &self,
        input_digest: Digest32,
        output_digest: Digest32,
    ) -> (usize, Digest32) {
        let state = self.read_state();
        (
            state.chain.len(),
            state.chain.preview_append_root(input_digest, output_digest),
        )
    }

    fn verify_afir_stateless(
        &self,
        receipt: &AfirReceipt,
        session_id: &str,
        input_digest: &Digest32,
        output_digest: &Digest32,
        candidate_root: &Digest32,
    ) -> Result<(), RoutingError> {
        verify_afir_stateless(
            receipt,
            &self.trusted_afir_keys,
            session_id,
            input_digest,
            output_digest,
            candidate_root,
        )
    }

    fn commit_verified_step(
        &self,
        expected_chain_len: usize,
        candidate_root: Digest32,
        input_digest: Digest32,
        output_digest: Digest32,
        is_root_bound: bool,
        verified_artifact: &VerifiedProofArtifact,
    ) -> Result<Digest32, RoutingError> {
        let mut state = self.write_state();

        if is_root_bound && state.chain.len() != expected_chain_len {
            return Err(RoutingError::StaleChainHead {
                expected_len: expected_chain_len,
                actual_len: state.chain.len(),
            });
        }

        if let VerifiedProofArtifact::Afir(receipt) = verified_artifact {
            if let Some(ref mut guard) = state.replay_guard {
                let now_secs = (self.clock)();
                guard.check_and_record(receipt, now_secs)?;
            }
        }

        let committed_root = state.chain.append_step(input_digest, output_digest);
        if is_root_bound {
            debug_assert_eq!(committed_root, candidate_root);
        }
        Ok(committed_root)
    }

    /// Verify `proof` against the candidate `inference_root` and, only if verification
    /// succeeds, append the step to `InferenceChain` and emit a [`RoutedInferenceEnvelope`].
    pub fn route_inference(
        &self,
        session_id: &str,
        input_digest: Digest32,
        output_digest: Digest32,
        proof: AttestationProof,
    ) -> Result<RoutedInferenceEnvelope, RoutingError> {
        // Fase 1: captura instantânea sob trava curta de leitura
        let (expected_chain_len, candidate_root) =
            self.snapshot_candidate_root(input_digest, output_digest);

        // Fase 2: verificação sem manter nenhuma trava
        let (route, verified_artifact, is_root_bound) = match proof {
            AttestationProof::Afir(receipt) => {
                self.verify_afir_stateless(
                    &receipt,
                    session_id,
                    &input_digest,
                    &output_digest,
                    &candidate_root,
                )?;
                (
                    ProvenanceRoute::AfirDefault,
                    VerifiedProofArtifact::Afir(receipt),
                    true,
                )
            }
            AttestationProof::Tee(quote) => {
                let verified = self.tee_verifier.verify_quote(&quote, &candidate_root)?;
                (
                    ProvenanceRoute::TeeAccelerated,
                    VerifiedProofArtifact::Tee(Box::new(verified)),
                    true,
                )
            }
            AttestationProof::Zkml(zkml_proof) => {
                self.zkml_verifier
                    .verify(&zkml_proof, &input_digest, &output_digest)?;
                (
                    ProvenanceRoute::ZkmlCertified,
                    VerifiedProofArtifact::Zkml(zkml_proof),
                    false,
                )
            }
            AttestationProof::DualTeeZkml {
                tee_quote,
                zkml_proof,
            } => {
                let verified_tee = self
                    .tee_verifier
                    .verify_quote(&tee_quote, &candidate_root)?;
                self.zkml_verifier
                    .verify(&zkml_proof, &input_digest, &output_digest)?;
                (
                    ProvenanceRoute::DualTeeZkml,
                    VerifiedProofArtifact::DualTeeZkml {
                        tee: Box::new(verified_tee),
                        zkml: zkml_proof,
                    },
                    true,
                )
            }
        };

        // Fase 3: validação otimista e efetivação sob trava curta de escrita
        let committed_root = self.commit_verified_step(
            expected_chain_len,
            candidate_root,
            input_digest,
            output_digest,
            is_root_bound,
            &verified_artifact,
        )?;

        Ok(RoutedInferenceEnvelope {
            route,
            session_id: session_id.to_string(),
            inference_root: committed_root,
            proof: verified_artifact,
        })
    }

    /// Async variant of [`Self::route_inference`] for callers running inside a Tokio runtime.
    /// Offloads heavy ZKML SNARK verification via `tokio::task::spawn_blocking` and executes
    /// verification lock-free in three phases (snapshot -> verify -> optimistic commit).
    pub async fn route_inference_async(
        &self,
        session_id: &str,
        input_digest: Digest32,
        output_digest: Digest32,
        proof: AttestationProof,
    ) -> Result<RoutedInferenceEnvelope, RoutingError> {
        // Fase 1: captura instantânea sob trava curta de leitura (liberada antes de qualquer await)
        let (expected_chain_len, candidate_root) =
            self.snapshot_candidate_root(input_digest, output_digest);

        // Fase 2: verificação assíncrona sem manter nenhuma trava
        let (route, verified_artifact, is_root_bound) = match proof {
            AttestationProof::Afir(receipt) => {
                self.verify_afir_stateless(
                    &receipt,
                    session_id,
                    &input_digest,
                    &output_digest,
                    &candidate_root,
                )?;
                (
                    ProvenanceRoute::AfirDefault,
                    VerifiedProofArtifact::Afir(receipt),
                    true,
                )
            }
            AttestationProof::Tee(quote) => {
                let verified = self
                    .tee_verifier
                    .verify_quote_async(&quote, &candidate_root)
                    .await?;
                (
                    ProvenanceRoute::TeeAccelerated,
                    VerifiedProofArtifact::Tee(Box::new(verified)),
                    true,
                )
            }
            AttestationProof::Zkml(zkml_proof) => {
                let verifier = Arc::clone(&self.zkml_verifier);
                let proof_clone = zkml_proof.clone();
                tokio::task::spawn_blocking(move || {
                    verifier.verify(&proof_clone, &input_digest, &output_digest)
                })
                .await
                .map_err(|e| {
                    RoutingError::ZkmlVerification(ZkmlError::VerificationFailed {
                        reason: format!("tarefa ZKML cancelada: {e}"),
                    })
                })??;
                (
                    ProvenanceRoute::ZkmlCertified,
                    VerifiedProofArtifact::Zkml(zkml_proof),
                    false,
                )
            }
            AttestationProof::DualTeeZkml {
                tee_quote,
                zkml_proof,
            } => {
                let tee_fut = async {
                    self.tee_verifier
                        .verify_quote_async(&tee_quote, &candidate_root)
                        .await
                        .map_err(RoutingError::from)
                };

                let verifier = Arc::clone(&self.zkml_verifier);
                let proof_clone = zkml_proof.clone();
                let zkml_fut = async move {
                    tokio::task::spawn_blocking(move || {
                        verifier.verify(&proof_clone, &input_digest, &output_digest)
                    })
                    .await
                    .map_err(|e| {
                        RoutingError::ZkmlVerification(ZkmlError::VerificationFailed {
                            reason: format!("tarefa ZKML cancelada: {e}"),
                        })
                    })?
                    .map_err(RoutingError::from)
                };

                let (verified_tee, ()) = tokio::try_join!(tee_fut, zkml_fut)?;

                (
                    ProvenanceRoute::DualTeeZkml,
                    VerifiedProofArtifact::DualTeeZkml {
                        tee: Box::new(verified_tee),
                        zkml: zkml_proof,
                    },
                    true,
                )
            }
        };

        // Fase 3: validação otimista e efetivação sob trava curta de escrita (sem awaits)
        let committed_root = self.commit_verified_step(
            expected_chain_len,
            candidate_root,
            input_digest,
            output_digest,
            is_root_bound,
            &verified_artifact,
        )?;

        Ok(RoutedInferenceEnvelope {
            route,
            session_id: session_id.to_string(),
            inference_root: committed_root,
            proof: verified_artifact,
        })
    }

    /// Mandatory critical-inference entrypoint: rejects any single-layer proof and requires
    /// [`AttestationProof::DualTeeZkml`] (both Intel TDX attestation AND real ZKML SNARK).
    pub async fn route_critical_inference_async(
        &self,
        session_id: &str,
        input_digest: Digest32,
        output_digest: Digest32,
        proof: AttestationProof,
    ) -> Result<RoutedInferenceEnvelope, RoutingError> {
        match proof {
            AttestationProof::DualTeeZkml { .. } => {
                self.route_inference_async(session_id, input_digest, output_digest, proof)
                    .await
            }
            _ => Err(RoutingError::CriticalRouteRequiresDualProof),
        }
    }

    pub fn current_inference_root(&self) -> Digest32 {
        self.read_state().chain.compute_root()
    }

    pub fn chain_len(&self) -> usize {
        self.read_state().chain.len()
    }

    /// Captura atomicamente `(inference_root, chain_len)` sob a mesma trava compartilhada de leitura.
    pub fn chain_snapshot(&self) -> (Digest32, usize) {
        let state = self.read_state();
        (state.chain.compute_root(), state.chain.len())
    }
}

impl Default for SemanticInferenceRouter {
    fn default() -> Self {
        Self::new()
    }
}

/// Executa a fase 1 de verificação assíncrona (AFiR offline, TEE, ZKML ou `DualTeeZkml`
/// concorrente) usando um [`PreparedVerification`], sem emprestar [`SemanticInferenceRouter`].
pub async fn verify_prepared_async(
    prepared: PreparedVerification,
    session_id: &str,
    input_digest: Digest32,
    output_digest: Digest32,
    proof: AttestationProof,
) -> Result<VerifiedInference, RoutingError> {
    let (route, verified_artifact) = match proof {
        AttestationProof::Afir(receipt) => {
            verify_afir_stateless(
                &receipt,
                &prepared.trusted_afir_keys,
                session_id,
                &input_digest,
                &output_digest,
                &prepared.candidate_root,
            )?;
            (
                ProvenanceRoute::AfirDefault,
                VerifiedProofArtifact::Afir(receipt),
            )
        }
        AttestationProof::Tee(quote) => {
            let verified = prepared
                .tee_verifier
                .verify_quote_async(&quote, &prepared.candidate_root)
                .await?;
            (
                ProvenanceRoute::TeeAccelerated,
                VerifiedProofArtifact::Tee(Box::new(verified)),
            )
        }
        AttestationProof::Zkml(zkml_proof) => {
            let verifier = Arc::clone(&prepared.zkml_verifier);
            let proof_clone = zkml_proof.clone();
            tokio::task::spawn_blocking(move || {
                verifier.verify(&proof_clone, &input_digest, &output_digest)
            })
            .await
            .map_err(|e| {
                RoutingError::ZkmlVerification(ZkmlError::VerificationFailed {
                    reason: format!("tarefa ZKML cancelada: {e}"),
                })
            })??;
            (
                ProvenanceRoute::ZkmlCertified,
                VerifiedProofArtifact::Zkml(zkml_proof),
            )
        }
        AttestationProof::DualTeeZkml {
            tee_quote,
            zkml_proof,
        } => {
            let tee_fut = async {
                prepared
                    .tee_verifier
                    .verify_quote_async(&tee_quote, &prepared.candidate_root)
                    .await
                    .map_err(RoutingError::from)
            };
            let verifier = Arc::clone(&prepared.zkml_verifier);
            let proof_clone = zkml_proof.clone();
            let zkml_fut = async move {
                tokio::task::spawn_blocking(move || {
                    verifier.verify(&proof_clone, &input_digest, &output_digest)
                })
                .await
                .map_err(|e| {
                    RoutingError::ZkmlVerification(ZkmlError::VerificationFailed {
                        reason: format!("tarefa ZKML cancelada: {e}"),
                    })
                })?
                .map_err(RoutingError::from)
            };
            let (verified_tee, ()) = tokio::try_join!(tee_fut, zkml_fut)?;
            (
                ProvenanceRoute::DualTeeZkml,
                VerifiedProofArtifact::DualTeeZkml {
                    tee: Box::new(verified_tee),
                    zkml: zkml_proof,
                },
            )
        }
    };

    Ok(VerifiedInference {
        route,
        session_id: session_id.to_string(),
        proof: verified_artifact,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_afir::signer::AfirSigner;
    use arkhe_crypto::MlDsa65KeyPair;
    use arkhe_spice::{ZkmlBackend, INTEL_TDX_VENDOR};

    const TEST_TS: u64 = 1_770_000_000;
    const TEST_NONCE: [u8; 16] = [0x11; 16];

    fn make_valid_afir_receipt(
        router: &SemanticInferenceRouter,
        signer: &AfirSigner,
        session_id: &str,
        in_d: Digest32,
        out_d: Digest32,
    ) -> AfirReceipt {
        let candidate_root = router.preview_next_root(in_d, out_d);
        signer
            .issue_receipt(
                session_id,
                1,
                TEST_TS,
                TEST_NONCE,
                "bafk2-blake3-llama3-weights",
                in_d,
                out_d,
                candidate_root,
            )
            .expect("valid receipt")
    }

    #[test]
    fn routes_verified_afir_receipt_and_attaches_artifact() {
        let signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let router = SemanticInferenceRouter::new()
            .with_trusted_afir_keys(vec![signer.public_key().clone()]);
        let in_d = arkhe_core::hash_blake3(b"prompt");
        let out_d = arkhe_core::hash_blake3(b"completion");
        let receipt = make_valid_afir_receipt(&router, &signer, "sess-afir", in_d, out_d);
        let expected_root = receipt.inference_root;

        let env = router
            .route_inference(
                "sess-afir",
                in_d,
                out_d,
                AttestationProof::Afir(receipt.clone()),
            )
            .expect("valid AFiR receipt should route");

        assert_eq!(env.route, ProvenanceRoute::AfirDefault);
        assert_eq!(env.session_id, "sess-afir");
        assert_eq!(env.inference_root, expected_root);
        assert_eq!(env.proof, VerifiedProofArtifact::Afir(receipt));
        assert_eq!(router.chain_len(), 1);
        assert_eq!(router.current_inference_root(), expected_root);
    }

    #[test]
    fn rejects_untrusted_afir_receipt_without_mutating_chain() {
        let trusted_signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let untrusted_signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let router = SemanticInferenceRouter::new()
            .with_trusted_afir_keys(vec![trusted_signer.public_key().clone()]);
        let in_d = arkhe_core::hash_blake3(b"prompt");
        let out_d = arkhe_core::hash_blake3(b"completion");
        let untrusted = make_valid_afir_receipt(&router, &untrusted_signer, "sess-1", in_d, out_d);

        let err = router
            .route_inference("sess-1", in_d, out_d, AttestationProof::Afir(untrusted))
            .expect_err("untrusted AFiR receipt must fail");

        assert!(matches!(
            err,
            RoutingError::AfirVerification(AfirVerificationError::UntrustedSigner)
        ));
        assert_eq!(router.chain_len(), 0);
    }

    #[test]
    fn rejects_tampered_afir_receipt_without_mutating_chain() {
        let signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let router = SemanticInferenceRouter::new()
            .with_trusted_afir_keys(vec![signer.public_key().clone()]);
        let in_d = arkhe_core::hash_blake3(b"prompt");
        let out_d = arkhe_core::hash_blake3(b"completion");
        let mut tampered = make_valid_afir_receipt(&router, &signer, "sess-1", in_d, out_d);
        tampered.output_digest = arkhe_core::hash_blake3(b"tampered");

        let err = router
            .route_inference("sess-1", in_d, out_d, AttestationProof::Afir(tampered))
            .expect_err("tampered AFiR receipt must fail");

        assert!(matches!(err, RoutingError::AfirVerification(_)));
        assert_eq!(router.chain_len(), 0);
        assert_eq!(router.current_inference_root(), Digest32::ZERO);
    }

    #[test]
    fn rejects_afir_binding_mismatches_without_mutating_chain() {
        let signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let router = SemanticInferenceRouter::new()
            .with_trusted_afir_keys(vec![signer.public_key().clone()]);
        let in_d = arkhe_core::hash_blake3(b"in");
        let out_d = arkhe_core::hash_blake3(b"out");

        // Wrong session_id (validly signed for a different session)
        let wrong_session = make_valid_afir_receipt(&router, &signer, "sess-other", in_d, out_d);
        assert!(matches!(
            router.route_inference(
                "sess-expected",
                in_d,
                out_d,
                AttestationProof::Afir(wrong_session)
            ),
            Err(RoutingError::AfirBindingMismatch {
                field: "session_id",
                ..
            })
        ));

        // Wrong inference_root (validly signed for Digest32::ZERO)
        let wrong_root = signer
            .issue_receipt(
                "sess-expected",
                1,
                TEST_TS,
                TEST_NONCE,
                "bafk2-weights",
                in_d,
                out_d,
                Digest32::ZERO,
            )
            .unwrap();
        assert!(matches!(
            router.route_inference(
                "sess-expected",
                in_d,
                out_d,
                AttestationProof::Afir(wrong_root)
            ),
            Err(RoutingError::AfirBindingMismatch {
                field: "inference_root",
                ..
            })
        ));

        assert_eq!(router.chain_len(), 0);
        assert_eq!(router.current_inference_root(), Digest32::ZERO);
    }

    #[test]
    fn rejects_forged_tee_quotes_and_unsupported_vendors_without_mutating_chain() {
        let router = SemanticInferenceRouter::new();
        let in_d = arkhe_core::hash_blake3(b"in");
        let out_d = arkhe_core::hash_blake3(b"out");
        let candidate_root = router.preview_next_root(in_d, out_d);

        let sev_snp_stub = TeeQuote {
            vendor: "AMD-SEV-SNP".into(),
            enclave_measurement: Digest32::ZERO,
            report_data: candidate_root,
            raw_quote: b"forged-quote-stub".to_vec(),
        };
        assert!(matches!(
            router.route_inference("sess-tee", in_d, out_d, AttestationProof::Tee(sev_snp_stub)),
            Err(RoutingError::TeeVerification(
                TeeVerificationError::UnsupportedVendor { .. }
            ))
        ));

        let tdx_forged = TeeQuote {
            vendor: INTEL_TDX_VENDOR.into(),
            enclave_measurement: Digest32::ZERO,
            report_data: candidate_root,
            raw_quote: b"not-a-valid-tdx-quote".to_vec(),
        };
        assert!(matches!(
            router.route_inference("sess-tee", in_d, out_d, AttestationProof::Tee(tdx_forged)),
            Err(RoutingError::TeeVerification(_))
        ));

        assert_eq!(router.chain_len(), 0);
        assert_eq!(router.current_inference_root(), Digest32::ZERO);
    }

    #[test]
    fn rejects_unimplemented_zkml_proofs_without_mutating_chain() {
        let router = SemanticInferenceRouter::new();
        let in_d = arkhe_core::hash_blake3(b"in");
        let out_d = arkhe_core::hash_blake3(b"out");
        let model_commit = arkhe_core::hash_blake3(b"model");

        let mut buf = Vec::new();
        buf.extend_from_slice(model_commit.as_bytes());
        buf.extend_from_slice(in_d.as_bytes());
        buf.extend_from_slice(out_d.as_bytes());
        let forged_zkml = ZkmlProof {
            proof_system: "Halo2-KZG".into(),
            model_commitment: model_commit,
            proof_bytes: arkhe_core::hash_blake3(&buf).as_bytes().to_vec(),
        };

        let res =
            router.route_inference("sess-zk", in_d, out_d, AttestationProof::Zkml(forged_zkml));
        assert!(matches!(
            res,
            Err(RoutingError::ZkmlVerification(
                ZkmlError::UnimplementedProofSystem { .. }
            ))
        ));

        assert_eq!(router.chain_len(), 0);
        assert_eq!(router.current_inference_root(), Digest32::ZERO);
    }

    #[test]
    fn routes_zkml_when_real_backend_accepts_and_attaches_proof() {
        struct AcceptingBackend;
        impl ZkmlBackend for AcceptingBackend {
            fn verify(
                &self,
                _proof: &ZkmlProof,
                _input_digest: &Digest32,
                _output_digest: &Digest32,
            ) -> Result<(), ZkmlError> {
                Ok(())
            }
        }

        let router = SemanticInferenceRouter::with_verifiers(
            TeeQuoteVerifier::strict_default(),
            ZkmlVerifier::with_backend(AcceptingBackend),
        );
        let in_d = arkhe_core::hash_blake3(b"in");
        let out_d = arkhe_core::hash_blake3(b"out");
        let expected_root = router.preview_next_root(in_d, out_d);

        let zkml_proof = ZkmlProof {
            proof_system: "Halo2-KZG".into(),
            model_commitment: arkhe_core::hash_blake3(b"model"),
            proof_bytes: vec![0xde, 0xad, 0xbe, 0xef],
        };

        let env = router
            .route_inference(
                "sess-zk-ok",
                in_d,
                out_d,
                AttestationProof::Zkml(zkml_proof.clone()),
            )
            .expect("custom backend should accept");

        assert_eq!(env.route, ProvenanceRoute::ZkmlCertified);
        assert_eq!(env.inference_root, expected_root);
        assert_eq!(env.proof, VerifiedProofArtifact::Zkml(zkml_proof));
        assert_eq!(router.chain_len(), 1);
    }

    struct TestVerifiedTdxBackend;

    #[async_trait::async_trait]
    impl TeeVerifierBackend for TestVerifiedTdxBackend {
        fn verify_quote(
            &self,
            quote: &TeeQuote,
            expected_inference_root: &Digest32,
        ) -> Result<VerifiedTeeAttestation, TeeVerificationError> {
            if quote.vendor != INTEL_TDX_VENDOR {
                return Err(TeeVerificationError::UnsupportedVendor {
                    vendor: quote.vendor.clone(),
                });
            }
            if quote.report_data != *expected_inference_root {
                return Err(TeeVerificationError::ClaimedReportDataMismatch {
                    expected: *expected_inference_root,
                    claimed: quote.report_data,
                });
            }
            if quote.raw_quote != b"VALID_TEST_TDX_QUOTE" {
                return Err(TeeVerificationError::EmptyQuote);
            }
            Ok(VerifiedTeeAttestation {
                vendor: INTEL_TDX_VENDOR.to_string(),
                quote_version: 4,
                report_kind: arkhe_tee::TdReportKind::Td10,
                mr_td: arkhe_tee::Digest48::from([0xaa; 48]),
                rtmrs: [arkhe_tee::Digest48::from([0x11; 48]); 4],
                report_data: arkhe_tee::ReportData64::from(arkhe_tee::derive_report_data(
                    expected_inference_root.as_bytes(),
                )),
                tcb_status: "UpToDate".into(),
                advisory_ids: vec![],
                collateral_source: arkhe_tee::CollateralSource::LocalCache {
                    path: "test-cache".into(),
                },
                collateral_validity: arkhe_tee::CollateralValidity::Fresh,
                degraded: false,
                verified_at_unix_us: 1_770_000_000_000_000,
                quote_digest: arkhe_core::hash_blake3(&quote.raw_quote),
            })
        }
    }

    /// Dublê de teste explícito para [`ZkmlBackend`] usado apenas em testes unitários.
    struct TestVerifiedZkmlBackend;

    impl TestVerifiedZkmlBackend {
        fn make_test_proof(
            model_commitment: &Digest32,
            input_digest: &Digest32,
            output_digest: &Digest32,
        ) -> ZkmlProof {
            let mut payload = Vec::with_capacity(96);
            payload.extend_from_slice(model_commitment.as_bytes());
            payload.extend_from_slice(input_digest.as_bytes());
            payload.extend_from_slice(output_digest.as_bytes());
            ZkmlProof {
                proof_system: arkhe_spice::HALO2_IPA_PROOF_SYSTEM.into(),
                model_commitment: *model_commitment,
                proof_bytes: payload,
            }
        }
    }

    impl ZkmlBackend for TestVerifiedZkmlBackend {
        fn verify(
            &self,
            proof: &ZkmlProof,
            input_digest: &Digest32,
            output_digest: &Digest32,
        ) -> Result<(), ZkmlError> {
            let expected =
                Self::make_test_proof(&proof.model_commitment, input_digest, output_digest);
            if proof.proof_system != expected.proof_system
                || proof.proof_bytes != expected.proof_bytes
            {
                return Err(ZkmlError::VerificationFailed {
                    reason: "prova de teste ZKML adulterada".into(),
                });
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn default_router_fails_closed_on_zkml_and_dual_routes() {
        let default_router = SemanticInferenceRouter::new();
        let in_d = arkhe_core::hash_blake3(b"default-prompt");
        let out_d = arkhe_core::hash_blake3(b"default-completion");
        let model_commit = arkhe_core::hash_blake3(b"llama3-70b-frozen");
        let zkml_proof = TestVerifiedZkmlBackend::make_test_proof(&model_commit, &in_d, &out_d);

        assert!(matches!(
            default_router
                .route_inference_async(
                    "sess-default-zkml",
                    in_d,
                    out_d,
                    AttestationProof::Zkml(zkml_proof.clone())
                )
                .await,
            Err(RoutingError::ZkmlVerification(
                ZkmlError::UnimplementedProofSystem { .. }
            ))
        ));
        assert_eq!(default_router.chain_len(), 0);

        let dual_default_zkml =
            SemanticInferenceRouter::with_backends(TestVerifiedTdxBackend, ZkmlVerifier::new());
        let candidate_root = dual_default_zkml.preview_next_root(in_d, out_d);
        let valid_tee = TeeQuote {
            vendor: INTEL_TDX_VENDOR.into(),
            enclave_measurement: arkhe_core::hash_blake3(b"mrtd"),
            report_data: candidate_root,
            raw_quote: b"VALID_TEST_TDX_QUOTE".to_vec(),
        };

        assert!(matches!(
            dual_default_zkml
                .route_critical_inference_async(
                    "sess-default-dual",
                    in_d,
                    out_d,
                    AttestationProof::DualTeeZkml {
                        tee_quote: valid_tee,
                        zkml_proof,
                    }
                )
                .await,
            Err(RoutingError::ZkmlVerification(
                ZkmlError::UnimplementedProofSystem { .. }
            ))
        ));
        assert_eq!(dual_default_zkml.chain_len(), 0);
    }

    #[tokio::test]
    async fn dual_tee_zkml_with_injected_backend_enforces_both_layers() {
        let router = SemanticInferenceRouter::with_backends(
            TestVerifiedTdxBackend,
            ZkmlVerifier::with_backend(TestVerifiedZkmlBackend),
        );
        let in_d = arkhe_core::hash_blake3(b"critical-prompt-injected");
        let out_d = arkhe_core::hash_blake3(b"critical-completion-injected");
        let model_commit = arkhe_core::hash_blake3(b"llama3-70b-frozen");
        let candidate_root = router.preview_next_root(in_d, out_d);

        let valid_tee = TeeQuote {
            vendor: INTEL_TDX_VENDOR.into(),
            enclave_measurement: arkhe_core::hash_blake3(b"mrtd"),
            report_data: candidate_root,
            raw_quote: b"VALID_TEST_TDX_QUOTE".to_vec(),
        };
        let valid_zkml = TestVerifiedZkmlBackend::make_test_proof(&model_commit, &in_d, &out_d);

        let mut bad_zkml = valid_zkml.clone();
        bad_zkml.proof_bytes[0] ^= 0xFF;
        assert!(matches!(
            router
                .route_critical_inference_async(
                    "sess-crit-inj",
                    in_d,
                    out_d,
                    AttestationProof::DualTeeZkml {
                        tee_quote: valid_tee.clone(),
                        zkml_proof: bad_zkml,
                    }
                )
                .await,
            Err(RoutingError::ZkmlVerification(_))
        ));
        assert_eq!(router.chain_len(), 0);

        let env = router
            .route_critical_inference_async(
                "sess-crit-inj",
                in_d,
                out_d,
                AttestationProof::DualTeeZkml {
                    tee_quote: valid_tee,
                    zkml_proof: valid_zkml,
                },
            )
            .await
            .expect("valid DualTeeZkml proof with injected backend must succeed");
        assert_eq!(env.route, ProvenanceRoute::DualTeeZkml);
        assert_eq!(env.inference_root, candidate_root);
        assert_eq!(router.chain_len(), 1);
    }

    #[tokio::test]
    async fn dual_tee_zkml_rejects_halo2_kzg_and_single_layer_proofs_without_mutating_chain() {
        let router =
            SemanticInferenceRouter::with_backends(TestVerifiedTdxBackend, ZkmlVerifier::new());
        let in_d = arkhe_core::hash_blake3(b"critical-prompt");
        let out_d = arkhe_core::hash_blake3(b"critical-completion");
        let model_commit = arkhe_core::hash_blake3(b"llama3-70b-frozen");
        let candidate_root = router.preview_next_root(in_d, out_d);

        let valid_tee = TeeQuote {
            vendor: INTEL_TDX_VENDOR.into(),
            enclave_measurement: arkhe_core::hash_blake3(b"mrtd"),
            report_data: candidate_root,
            raw_quote: b"VALID_TEST_TDX_QUOTE".to_vec(),
        };
        let halo2_payload = ZkmlProof {
            proof_system: arkhe_spice::LEGACY_HALO2_KZG_PROOF_SYSTEM.into(),
            model_commitment: model_commit,
            proof_bytes: b"ARKHE-HALO2-KZG-v2forged-payload".to_vec(),
        };

        // Provas de camada única (somente TEE ou somente ZKML) devem ser rejeitadas em rotas críticas.
        assert!(matches!(
            router
                .route_critical_inference_async(
                    "sess-crit",
                    in_d,
                    out_d,
                    AttestationProof::Tee(valid_tee.clone())
                )
                .await,
            Err(RoutingError::CriticalRouteRequiresDualProof)
        ));
        assert!(matches!(
            router
                .route_critical_inference_async(
                    "sess-crit",
                    in_d,
                    out_d,
                    AttestationProof::Zkml(halo2_payload.clone())
                )
                .await,
            Err(RoutingError::CriticalRouteRequiresDualProof)
        ));
        assert_eq!(router.chain_len(), 0);

        // TEE válido + prova Halo2-KZG deve falhar de forma fechada sem mutar a cadeia.
        assert!(matches!(
            router
                .route_critical_inference_async(
                    "sess-crit-halo2",
                    in_d,
                    out_d,
                    AttestationProof::DualTeeZkml {
                        tee_quote: valid_tee,
                        zkml_proof: halo2_payload,
                    }
                )
                .await,
            Err(RoutingError::ZkmlVerification(
                ZkmlError::UnimplementedProofSystem { proof_system }
            )) if proof_system == arkhe_spice::LEGACY_HALO2_KZG_PROOF_SYSTEM
        ));
        assert_eq!(router.chain_len(), 0);
    }

    #[cfg(feature = "zkml-risc0")]
    #[tokio::test]
    async fn dual_tee_zkml_rejects_forged_risc0_seals_without_mutating_chain() {
        let image_id = arkhe_core::hash_blake3(b"risc0-guest-image");
        let router =
            SemanticInferenceRouter::with_risc0_stark(TestVerifiedTdxBackend, vec![image_id]);
        let in_d = arkhe_core::hash_blake3(b"critical-prompt");
        let out_d = arkhe_core::hash_blake3(b"critical-completion");
        let model_commit = arkhe_core::hash_blake3(b"llama3-70b-frozen");
        let candidate_root = router.preview_next_root(in_d, out_d);

        let valid_tee = TeeQuote {
            vendor: INTEL_TDX_VENDOR.into(),
            enclave_measurement: arkhe_core::hash_blake3(b"mrtd"),
            report_data: candidate_root,
            raw_quote: b"VALID_TEST_TDX_QUOTE".to_vec(),
        };

        // Selo BLAKE3 forjado legado deve ser rejeitado sem alterar a cadeia.
        let mut forged_bytes = b"ARKHE-RISC0-v1".to_vec();
        forged_bytes.extend_from_slice(image_id.as_bytes());
        forged_bytes.extend_from_slice(&[0xCC; 64]);
        let forged_risc0 = ZkmlProof {
            proof_system: arkhe_spice::RISC0_PROOF_SYSTEM.into(),
            model_commitment: model_commit,
            proof_bytes: forged_bytes,
        };

        assert!(matches!(
            router
                .route_critical_inference_async(
                    "sess-risc0-forged",
                    in_d,
                    out_d,
                    AttestationProof::DualTeeZkml {
                        tee_quote: valid_tee,
                        zkml_proof: forged_risc0,
                    }
                )
                .await,
            Err(RoutingError::ZkmlVerification(
                ZkmlError::VerificationFailed { .. }
            ))
        ));
        assert_eq!(router.chain_len(), 0);
    }

    #[cfg(feature = "zkml-risc0")]
    #[tokio::test]
    async fn dual_tee_zkml_risc0_router_rejects_halo2_kzg_and_empty_allowlist_without_mutating_chain(
    ) {
        let allowed_image_id = arkhe_core::hash_blake3(b"risc0-guest-image");
        let router = SemanticInferenceRouter::with_risc0_stark(
            TestVerifiedTdxBackend,
            vec![allowed_image_id],
        );

        let in_d = arkhe_core::hash_blake3(b"risc0-prompt");
        let out_d = arkhe_core::hash_blake3(b"risc0-completion");
        let model_commit = arkhe_core::hash_blake3(b"llama3-70b-frozen");
        let candidate_root = router.preview_next_root(in_d, out_d);

        let valid_tee = TeeQuote {
            vendor: INTEL_TDX_VENDOR.into(),
            enclave_measurement: arkhe_core::hash_blake3(b"mrtd"),
            report_data: candidate_root,
            raw_quote: b"VALID_TEST_TDX_QUOTE".to_vec(),
        };

        // 1. Prova Halo2-KZG é rejeitada de forma fechada sem mutar a cadeia.
        let halo2_proof = ZkmlProof {
            proof_system: arkhe_spice::LEGACY_HALO2_KZG_PROOF_SYSTEM.into(),
            model_commitment: model_commit,
            proof_bytes: b"ARKHE-HALO2-KZG-v2forged".to_vec(),
        };
        assert!(matches!(
            router
                .route_critical_inference_async(
                    "sess-risc0-reject-halo2",
                    in_d,
                    out_d,
                    AttestationProof::DualTeeZkml {
                        tee_quote: valid_tee.clone(),
                        zkml_proof: halo2_proof,
                    }
                )
                .await,
            Err(RoutingError::ZkmlVerification(
                ZkmlError::UnimplementedProofSystem { proof_system }
            )) if proof_system == arkhe_spice::LEGACY_HALO2_KZG_PROOF_SYSTEM
        ));
        assert_eq!(router.chain_len(), 0);

        // 2. Lista de permissões vazia de image_id falha de forma fechada sem mutar a cadeia.
        let empty_allowlist_router =
            SemanticInferenceRouter::with_risc0_stark(TestVerifiedTdxBackend, vec![]);
        let forged_risc0 = ZkmlProof {
            proof_system: arkhe_spice::RISC0_PROOF_SYSTEM.into(),
            model_commitment: model_commit,
            proof_bytes: b"ARKHE-RISC0-STARK-v2:{}".to_vec(),
        };
        assert!(matches!(
            empty_allowlist_router
                .route_critical_inference_async(
                    "sess-risc0-empty-allowlist",
                    in_d,
                    out_d,
                    AttestationProof::DualTeeZkml {
                        tee_quote: valid_tee,
                        zkml_proof: forged_risc0,
                    }
                )
                .await,
            Err(RoutingError::ZkmlVerification(
                ZkmlError::VerificationFailed { .. }
            ))
        ));
        assert_eq!(empty_allowlist_router.chain_len(), 0);
    }

    #[tokio::test]
    async fn two_phase_parallel_verification_and_stale_head_fail_closed() {
        let signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let router = SemanticInferenceRouter::with_backends(
            TestVerifiedTdxBackend,
            ZkmlVerifier::with_backend(TestVerifiedZkmlBackend),
        )
        .with_trusted_afir_keys(vec![signer.public_key().clone()])
        .with_replay_policy_and_clock(ReplayPolicy::new(16, 16, 60, 10), || TEST_TS);

        let in_tee = arkhe_core::hash_blake3(b"in-tee");
        let out_tee = arkhe_core::hash_blake3(b"out-tee");
        let in_afir = arkhe_core::hash_blake3(b"in-afir");
        let out_afir = arkhe_core::hash_blake3(b"out-afir");
        let in_dual = arkhe_core::hash_blake3(b"in-dual");
        let out_dual = arkhe_core::hash_blake3(b"out-dual");
        let in_zkml = arkhe_core::hash_blake3(b"in-zkml");
        let out_zkml = arkhe_core::hash_blake3(b"out-zkml");
        let model_commit = arkhe_core::hash_blake3(b"llama3-70b");

        // Fase 1: prepara 4 snapshots simultâneos em chain_len == 0 (apenas &self)
        let prep_tee = router.prepare_verification(in_tee, out_tee);
        let prep_afir = router.prepare_verification(in_afir, out_afir);
        let prep_dual = router.prepare_verification(in_dual, out_dual);
        let prep_zkml = router.prepare_verification(in_zkml, out_zkml);

        assert_eq!(prep_tee.expected_chain_len(), 0);
        assert_eq!(prep_afir.expected_chain_len(), 0);
        assert_eq!(prep_dual.expected_chain_len(), 0);
        assert_eq!(prep_zkml.expected_chain_len(), 0);

        let tee_quote = TeeQuote {
            vendor: INTEL_TDX_VENDOR.into(),
            enclave_measurement: arkhe_core::hash_blake3(b"mrtd"),
            report_data: prep_tee.candidate_root(),
            raw_quote: b"VALID_TEST_TDX_QUOTE".to_vec(),
        };
        let afir_receipt = signer
            .issue_receipt(
                "sess-afir-stale",
                1,
                TEST_TS,
                [0x44; 16],
                "bafk2-weights",
                in_afir,
                out_afir,
                prep_afir.candidate_root(),
            )
            .expect("valid afir receipt");
        let dual_tee_quote = TeeQuote {
            vendor: INTEL_TDX_VENDOR.into(),
            enclave_measurement: arkhe_core::hash_blake3(b"mrtd"),
            report_data: prep_dual.candidate_root(),
            raw_quote: b"VALID_TEST_TDX_QUOTE".to_vec(),
        };
        let dual_zkml =
            TestVerifiedZkmlBackend::make_test_proof(&model_commit, &in_dual, &out_dual);
        let zkml_only =
            TestVerifiedZkmlBackend::make_test_proof(&model_commit, &in_zkml, &out_zkml);

        // Verifica todas as 4 provas em paralelo sem emprestar `router`
        let (v_tee, v_afir, v_dual, v_zkml) = tokio::join!(
            verify_prepared_async(
                prep_tee,
                "sess-tee",
                in_tee,
                out_tee,
                AttestationProof::Tee(tee_quote)
            ),
            verify_prepared_async(
                prep_afir,
                "sess-afir-stale",
                in_afir,
                out_afir,
                AttestationProof::Afir(afir_receipt)
            ),
            verify_prepared_async(
                prep_dual,
                "sess-dual-stale",
                in_dual,
                out_dual,
                AttestationProof::DualTeeZkml {
                    tee_quote: dual_tee_quote,
                    zkml_proof: dual_zkml,
                }
            ),
            verify_prepared_async(
                prep_zkml,
                "sess-zkml",
                in_zkml,
                out_zkml,
                AttestationProof::Zkml(zkml_only)
            ),
        );

        let v_tee = v_tee.expect("TEE verification should succeed");
        let v_afir = v_afir.expect("AFiR offline verification should succeed");
        let v_dual = v_dual.expect("DualTeeZkml verification should succeed");
        let v_zkml = v_zkml.expect("ZKML verification should succeed");

        // Fase 2: primeiro commit avança a cadeia para len == 1
        let env_tee = router
            .commit_verified(0, in_tee, out_tee, v_tee)
            .expect("first root-bound commit should succeed");
        assert_eq!(env_tee.route, ProvenanceRoute::TeeAccelerated);
        assert_eq!(router.chain_len(), 1);
        let root_after_first = router.current_inference_root();

        // Commits root-bound obsoletos (AFiR e DualTeeZkml) devem falhar fechados sem mutar a cadeia
        assert!(matches!(
            router.commit_verified(0, in_afir, out_afir, v_afir),
            Err(RoutingError::StaleChainHead {
                expected_len: 0,
                actual_len: 1,
            })
        ));
        assert_eq!(router.chain_len(), 1);
        assert_eq!(router.current_inference_root(), root_after_first);

        assert!(matches!(
            router.commit_verified(0, in_dual, out_dual, v_dual),
            Err(RoutingError::StaleChainHead {
                expected_len: 0,
                actual_len: 1,
            })
        ));
        assert_eq!(router.chain_len(), 1);
        assert_eq!(router.current_inference_root(), root_after_first);

        // Prova ZKML não é vinculada à raiz da cadeia e deve commitar normalmente
        let env_zkml = router
            .commit_verified(0, in_zkml, out_zkml, v_zkml)
            .expect("non-root-bound ZKML commit should succeed");
        assert_eq!(env_zkml.route, ProvenanceRoute::ZkmlCertified);
        assert_eq!(router.chain_len(), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dual_tee_zkml_verifies_tee_and_zkml_concurrently() {
        use std::sync::Mutex as StdMutex;
        use tokio::sync::oneshot;

        struct RendezvousTeeBackend {
            tee_started: StdMutex<Option<oneshot::Sender<()>>>,
            zkml_started: tokio::sync::Mutex<Option<oneshot::Receiver<()>>>,
        }

        #[async_trait::async_trait]
        impl TeeVerifierBackend for RendezvousTeeBackend {
            fn verify_quote(
                &self,
                quote: &TeeQuote,
                expected_inference_root: &Digest32,
            ) -> Result<VerifiedTeeAttestation, TeeVerificationError> {
                TestVerifiedTdxBackend.verify_quote(quote, expected_inference_root)
            }

            async fn verify_quote_async(
                &self,
                quote: &TeeQuote,
                expected_inference_root: &Digest32,
            ) -> Result<VerifiedTeeAttestation, TeeVerificationError> {
                if let Some(tx) = self.tee_started.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let rx = self
                    .zkml_started
                    .lock()
                    .await
                    .take()
                    .expect("zkml_started rx");
                tokio::time::timeout(std::time::Duration::from_secs(2), rx)
                    .await
                    .expect("TEE e ZKML devem executar concorrentemente")
                    .expect("zkml signal");
                self.verify_quote(quote, expected_inference_root)
            }
        }

        struct RendezvousZkmlBackend {
            zkml_started: StdMutex<Option<oneshot::Sender<()>>>,
            tee_started: StdMutex<Option<oneshot::Receiver<()>>>,
        }

        impl ZkmlBackend for RendezvousZkmlBackend {
            fn verify(
                &self,
                proof: &ZkmlProof,
                input_digest: &Digest32,
                output_digest: &Digest32,
            ) -> Result<(), ZkmlError> {
                if let Some(tx) = self.zkml_started.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let rx = self
                    .tee_started
                    .lock()
                    .unwrap()
                    .take()
                    .expect("tee_started rx");
                rx.blocking_recv().expect("tee signal");
                TestVerifiedZkmlBackend.verify(proof, input_digest, output_digest)
            }
        }

        let (tee_tx, tee_rx) = oneshot::channel();
        let (zkml_tx, zkml_rx) = oneshot::channel();

        let router = SemanticInferenceRouter::with_backends(
            RendezvousTeeBackend {
                tee_started: StdMutex::new(Some(tee_tx)),
                zkml_started: tokio::sync::Mutex::new(Some(zkml_rx)),
            },
            ZkmlVerifier::with_backend(RendezvousZkmlBackend {
                zkml_started: StdMutex::new(Some(zkml_tx)),
                tee_started: StdMutex::new(Some(tee_rx)),
            }),
        );

        let in_d = arkhe_core::hash_blake3(b"dual-concurrent-in");
        let out_d = arkhe_core::hash_blake3(b"dual-concurrent-out");
        let model_commit = arkhe_core::hash_blake3(b"model");
        let prepared = router.prepare_verification(in_d, out_d);
        let tee_quote = TeeQuote {
            vendor: INTEL_TDX_VENDOR.into(),
            enclave_measurement: arkhe_core::hash_blake3(b"mrtd"),
            report_data: prepared.candidate_root(),
            raw_quote: b"VALID_TEST_TDX_QUOTE".to_vec(),
        };
        let zkml_proof = TestVerifiedZkmlBackend::make_test_proof(&model_commit, &in_d, &out_d);

        let verified = verify_prepared_async(
            prepared,
            "sess-dual-concurrent",
            in_d,
            out_d,
            AttestationProof::DualTeeZkml {
                tee_quote,
                zkml_proof,
            },
        )
        .await
        .expect("DualTeeZkml deve verificar TEE e ZKML concorrentemente");

        assert_eq!(verified.route(), &ProvenanceRoute::DualTeeZkml);
        assert_eq!(verified.session_id(), "sess-dual-concurrent");
    }

    #[tokio::test]
    async fn verification_context_and_optimistic_commit_rejects_stale_root_bound_artifacts() {
        let signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let router = SemanticInferenceRouter::with_backends(
            TestVerifiedTdxBackend,
            ZkmlVerifier::with_backend(TestVerifiedZkmlBackend),
        )
        .with_trusted_afir_keys(vec![signer.public_key().clone()])
        .with_replay_policy_and_clock(ReplayPolicy::new(16, 16, 60, 10), || TEST_TS);

        let ctx = router.verification_context();
        assert_eq!(ctx.now_secs(), TEST_TS);

        let in_a = arkhe_core::hash_blake3(b"prompt-a");
        let out_a = arkhe_core::hash_blake3(b"out-a");
        let in_b = arkhe_core::hash_blake3(b"prompt-b");
        let out_b = arkhe_core::hash_blake3(b"out-b");

        let root_a = router.preview_next_root(in_a, out_a);
        let root_b = router.preview_next_root(in_b, out_b);

        let receipt_a = signer
            .issue_receipt(
                "sess-a",
                1,
                TEST_TS,
                [0xA1; 16],
                "bafk2-model",
                in_a,
                out_a,
                root_a,
            )
            .expect("receipt a");
        let tee_b = TeeQuote {
            vendor: INTEL_TDX_VENDOR.into(),
            enclave_measurement: arkhe_core::hash_blake3(b"mrtd"),
            report_data: root_b,
            raw_quote: b"VALID_TEST_TDX_QUOTE".to_vec(),
        };

        // Both verify concurrently against chain_len == 0
        let (art_a, art_b) = tokio::try_join!(
            ctx.verify_proof_async(
                "sess-a",
                in_a,
                out_a,
                root_a,
                AttestationProof::Afir(receipt_a)
            ),
            ctx.verify_proof_async("sess-b", in_b, out_b, root_b, AttestationProof::Tee(tee_b)),
        )
        .expect("both proofs should verify lock-free");

        // First commit succeeds at chain_len == 0
        let env_a = router
            .commit_verified_artifact("sess-a", in_a, out_a, 0, art_a)
            .expect("first commit must succeed");
        assert_eq!(env_a.inference_root, root_a);
        assert_eq!(router.chain_len(), 1);

        // Second root-bound commit with stale expected_chain_len == 0 MUST fail closed
        let err = router
            .commit_verified_artifact("sess-b", in_b, out_b, 0, art_b)
            .expect_err("stale root-bound commit must fail");
        assert!(matches!(
            err,
            RoutingError::StaleChainLength {
                expected_chain_len: 0,
                actual_chain_len: 1,
            }
        ));
        assert_eq!(router.chain_len(), 1);
        assert_eq!(router.current_inference_root(), root_a);

        // Non-root-bound ZKML artifact verified earlier STILL commits cleanly after chain advance
        let model_commit = arkhe_core::hash_blake3(b"model-zk");
        let zkml_proof = TestVerifiedZkmlBackend::make_test_proof(&model_commit, &in_b, &out_b);
        let art_zk = ctx
            .verify_proof_async(
                "sess-zk",
                in_b,
                out_b,
                Digest32::ZERO,
                AttestationProof::Zkml(zkml_proof),
            )
            .await
            .expect("zkml verify");
        let env_zk = router
            .commit_verified_artifact("sess-zk", in_b, out_b, 0, art_zk)
            .expect("non-root-bound zkml should commit cleanly");
        assert_eq!(env_zk.route, ProvenanceRoute::ZkmlCertified);
        assert_eq!(router.chain_len(), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn verification_context_runs_dual_tee_zkml_concurrently() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        struct OverlappingTeeBackend {
            in_flight: Arc<AtomicUsize>,
            max_in_flight: Arc<AtomicUsize>,
        }

        #[async_trait::async_trait]
        impl TeeVerifierBackend for OverlappingTeeBackend {
            fn verify_quote(
                &self,
                quote: &TeeQuote,
                expected_inference_root: &Digest32,
            ) -> Result<VerifiedTeeAttestation, TeeVerificationError> {
                TestVerifiedTdxBackend.verify_quote(quote, expected_inference_root)
            }

            async fn verify_quote_async(
                &self,
                quote: &TeeQuote,
                expected_inference_root: &Digest32,
            ) -> Result<VerifiedTeeAttestation, TeeVerificationError> {
                let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                self.max_in_flight.fetch_max(cur, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(40)).await;
                self.in_flight.fetch_sub(1, Ordering::SeqCst);
                TestVerifiedTdxBackend.verify_quote(quote, expected_inference_root)
            }
        }

        struct OverlappingZkmlBackend {
            in_flight: Arc<AtomicUsize>,
            max_in_flight: Arc<AtomicUsize>,
        }

        impl ZkmlBackend for OverlappingZkmlBackend {
            fn verify(
                &self,
                proof: &ZkmlProof,
                input_digest: &Digest32,
                output_digest: &Digest32,
            ) -> Result<(), ZkmlError> {
                let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                self.max_in_flight.fetch_max(cur, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(40));
                self.in_flight.fetch_sub(1, Ordering::SeqCst);
                TestVerifiedZkmlBackend.verify(proof, input_digest, output_digest)
            }
        }

        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let router = SemanticInferenceRouter::with_backends(
            OverlappingTeeBackend {
                in_flight: Arc::clone(&in_flight),
                max_in_flight: Arc::clone(&max_in_flight),
            },
            ZkmlVerifier::with_backend(OverlappingZkmlBackend {
                in_flight: Arc::clone(&in_flight),
                max_in_flight: Arc::clone(&max_in_flight),
            }),
        );
        let ctx = router.verification_context();
        let in_d = arkhe_core::hash_blake3(b"dual-in");
        let out_d = arkhe_core::hash_blake3(b"dual-out");
        let model_commit = arkhe_core::hash_blake3(b"dual-model");
        let candidate_root = router.preview_next_root(in_d, out_d);

        let tee_quote = TeeQuote {
            vendor: INTEL_TDX_VENDOR.into(),
            enclave_measurement: arkhe_core::hash_blake3(b"mrtd"),
            report_data: candidate_root,
            raw_quote: b"VALID_TEST_TDX_QUOTE".to_vec(),
        };
        let zkml_proof = TestVerifiedZkmlBackend::make_test_proof(&model_commit, &in_d, &out_d);

        let artifact = ctx
            .verify_proof_async(
                "sess-dual-overlap",
                in_d,
                out_d,
                candidate_root,
                AttestationProof::DualTeeZkml {
                    tee_quote,
                    zkml_proof,
                },
            )
            .await
            .expect("concurrent DualTeeZkml must succeed");

        assert_eq!(artifact.route(), ProvenanceRoute::DualTeeZkml);
        assert_eq!(
            max_in_flight.load(Ordering::SeqCst),
            2,
            "TEE and ZKML verifications must overlap concurrently"
        );
    }

    struct DelayedZkmlBackend {
        delay: std::time::Duration,
    }

    impl ZkmlBackend for DelayedZkmlBackend {
        fn verify(
            &self,
            _proof: &ZkmlProof,
            _input_digest: &Digest32,
            _output_digest: &Digest32,
        ) -> Result<(), ZkmlError> {
            std::thread::sleep(self.delay);
            Ok(())
        }
    }

    struct DelayedTdxBackend {
        delay: std::time::Duration,
    }

    #[async_trait::async_trait]
    impl TeeVerifierBackend for DelayedTdxBackend {
        fn verify_quote(
            &self,
            quote: &TeeQuote,
            expected_inference_root: &Digest32,
        ) -> Result<VerifiedTeeAttestation, TeeVerificationError> {
            TestVerifiedTdxBackend.verify_quote(quote, expected_inference_root)
        }

        async fn verify_quote_async(
            &self,
            quote: &TeeQuote,
            expected_inference_root: &Digest32,
        ) -> Result<VerifiedTeeAttestation, TeeVerificationError> {
            tokio::time::sleep(self.delay).await;
            TestVerifiedTdxBackend.verify_quote(quote, expected_inference_root)
        }
    }

    struct BarrierTdxBackend {
        barrier: Arc<tokio::sync::Barrier>,
    }

    #[async_trait::async_trait]
    impl TeeVerifierBackend for BarrierTdxBackend {
        fn verify_quote(
            &self,
            quote: &TeeQuote,
            expected_inference_root: &Digest32,
        ) -> Result<VerifiedTeeAttestation, TeeVerificationError> {
            TestVerifiedTdxBackend.verify_quote(quote, expected_inference_root)
        }

        async fn verify_quote_async(
            &self,
            quote: &TeeQuote,
            expected_inference_root: &Digest32,
        ) -> Result<VerifiedTeeAttestation, TeeVerificationError> {
            self.barrier.wait().await;
            TestVerifiedTdxBackend.verify_quote(quote, expected_inference_root)
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn parallel_zkml_verifications_run_concurrently_and_commit_all_steps() {
        let delay = std::time::Duration::from_millis(60);
        let n = 6usize;
        let router = Arc::new(SemanticInferenceRouter::with_verifiers(
            TeeQuoteVerifier::strict_default(),
            ZkmlVerifier::with_backend(DelayedZkmlBackend { delay }),
        ));

        let start = std::time::Instant::now();
        let mut handles = Vec::with_capacity(n);
        for i in 0..n {
            let router = Arc::clone(&router);
            handles.push(tokio::spawn(async move {
                let in_d = arkhe_core::hash_blake3(format!("par-in-{i}").as_bytes());
                let out_d = arkhe_core::hash_blake3(format!("par-out-{i}").as_bytes());
                let proof = ZkmlProof {
                    proof_system: arkhe_spice::HALO2_IPA_PROOF_SYSTEM.into(),
                    model_commitment: arkhe_core::hash_blake3(b"par-model"),
                    proof_bytes: vec![0x01, 0x02, 0x03],
                };
                router
                    .route_inference_async(
                        &format!("sess-par-{i}"),
                        in_d,
                        out_d,
                        AttestationProof::Zkml(proof),
                    )
                    .await
            }));
        }

        for h in handles {
            let env = h.await.expect("join").expect("zkml route must succeed");
            assert_eq!(env.route, ProvenanceRoute::ZkmlCertified);
        }
        let elapsed = start.elapsed();

        assert_eq!(router.chain_len(), n);
        // 6 requisições paralelas de 60ms devem concluir bem abaixo de 6 * 60ms = 360ms.
        assert!(
            elapsed < std::time::Duration::from_millis(240),
            "esperava execução paralela (~1x), mas levou {elapsed:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn dual_tee_zkml_overlaps_tee_and_zkml_verification_concurrently() {
        let delay = std::time::Duration::from_millis(80);
        let router = SemanticInferenceRouter::with_backends(
            DelayedTdxBackend { delay },
            ZkmlVerifier::with_backend(DelayedZkmlBackend { delay }),
        );
        let in_d = arkhe_core::hash_blake3(b"dual-overlap-in");
        let out_d = arkhe_core::hash_blake3(b"dual-overlap-out");
        let candidate_root = router.preview_next_root(in_d, out_d);

        let tee_quote = TeeQuote {
            vendor: INTEL_TDX_VENDOR.into(),
            enclave_measurement: arkhe_core::hash_blake3(b"mrtd"),
            report_data: candidate_root,
            raw_quote: b"VALID_TEST_TDX_QUOTE".to_vec(),
        };
        let zkml_proof = ZkmlProof {
            proof_system: arkhe_spice::HALO2_IPA_PROOF_SYSTEM.into(),
            model_commitment: arkhe_core::hash_blake3(b"dual-model"),
            proof_bytes: vec![0xde, 0xad, 0xbe, 0xef],
        };

        let start = std::time::Instant::now();
        let env = router
            .route_critical_inference_async(
                "sess-dual-overlap",
                in_d,
                out_d,
                AttestationProof::DualTeeZkml {
                    tee_quote,
                    zkml_proof,
                },
            )
            .await
            .expect("DualTeeZkml deve ser aceita");
        let elapsed = start.elapsed();

        assert_eq!(env.route, ProvenanceRoute::DualTeeZkml);
        assert_eq!(env.inference_root, candidate_root);
        assert_eq!(router.chain_len(), 1);
        // TEE (80ms) + ZKML (80ms) sobrepostos devem concluir abaixo do tempo sequencial (160ms).
        assert!(
            elapsed < std::time::Duration::from_millis(145),
            "esperava sobreposição TEE+ZKML via try_join!, mas levou {elapsed:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_root_bound_tee_race_commits_one_and_returns_stale_chain_head() {
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let router = Arc::new(SemanticInferenceRouter::with_backends(
            BarrierTdxBackend { barrier },
            ZkmlVerifier::new(),
        ));

        let in_a = arkhe_core::hash_blake3(b"race-in-a");
        let out_a = arkhe_core::hash_blake3(b"race-out-a");
        let root_a = router.preview_next_root(in_a, out_a);

        let in_b = arkhe_core::hash_blake3(b"race-in-b");
        let out_b = arkhe_core::hash_blake3(b"race-out-b");
        let root_b = router.preview_next_root(in_b, out_b);

        let quote_a = TeeQuote {
            vendor: INTEL_TDX_VENDOR.into(),
            enclave_measurement: arkhe_core::hash_blake3(b"mrtd"),
            report_data: root_a,
            raw_quote: b"VALID_TEST_TDX_QUOTE".to_vec(),
        };
        let quote_b = TeeQuote {
            vendor: INTEL_TDX_VENDOR.into(),
            enclave_measurement: arkhe_core::hash_blake3(b"mrtd"),
            report_data: root_b,
            raw_quote: b"VALID_TEST_TDX_QUOTE".to_vec(),
        };

        let r1 = Arc::clone(&router);
        let r2 = Arc::clone(&router);
        let (res_a, res_b) = tokio::join!(
            r1.route_inference_async("sess-race-a", in_a, out_a, AttestationProof::Tee(quote_a)),
            r2.route_inference_async("sess-race-b", in_b, out_b, AttestationProof::Tee(quote_b)),
        );

        let (ok_env, err) = match (res_a, res_b) {
            (Ok(env), Err(e)) | (Err(e), Ok(env)) => (env, e),
            other => panic!("esperava exatamente 1 sucesso e 1 StaleChainHead, recebeu {other:?}"),
        };

        assert!(matches!(
            err,
            RoutingError::StaleChainHead {
                expected_len: 0,
                actual_len: 1,
            }
        ));
        assert_eq!(router.chain_len(), 1);
        assert_eq!(router.current_inference_root(), ok_env.inference_root);
    }

    #[tokio::test]
    async fn stale_afir_head_fails_closed_without_mutating_chain_or_recording_nonce() {
        let signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let router = SemanticInferenceRouter::new()
            .with_trusted_afir_keys(vec![signer.public_key().clone()])
            .with_replay_policy_and_clock(ReplayPolicy::new(16, 16, 60, 10), || TEST_TS);

        let in_1 = arkhe_core::hash_blake3(b"afir-first-in");
        let out_1 = arkhe_core::hash_blake3(b"afir-first-out");
        let root_1 = router.preview_next_root(in_1, out_1);
        let receipt_1 = signer
            .issue_receipt(
                "sess-afir-race",
                1,
                TEST_TS,
                [0xA1; 16],
                "bafk2-llama3",
                in_1,
                out_1,
                root_1,
            )
            .expect("valid receipt 1");

        // Recibo concorrente preparado contra o mesmo chain_len == 0 com nonce [0xB2; 16].
        let in_2 = arkhe_core::hash_blake3(b"afir-second-in");
        let out_2 = arkhe_core::hash_blake3(b"afir-second-out");
        let stale_root_2 = router.preview_next_root(in_2, out_2);
        let stale_nonce = [0xB2; 16];
        let stale_receipt_2 = signer
            .issue_receipt(
                "sess-afir-race",
                2,
                TEST_TS,
                stale_nonce,
                "bafk2-llama3",
                in_2,
                out_2,
                stale_root_2,
            )
            .expect("valid stale receipt 2");

        // Primeiro recibo efetiva e avança a cadeia para len == 1.
        router
            .route_inference_async(
                "sess-afir-race",
                in_1,
                out_1,
                AttestationProof::Afir(receipt_1),
            )
            .await
            .expect("primeiro recibo deve ser efetivado");
        assert_eq!(router.chain_len(), 1);

        // Fase 3 do segundo recibo (que capturou expected_chain_len == 0) falha com StaleChainHead
        // sem mutar a cadeia e sem registrar `stale_nonce` na guarda de replay.
        let stale_err = router
            .commit_verified_step(
                0,
                stale_root_2,
                in_2,
                out_2,
                true,
                &VerifiedProofArtifact::Afir(stale_receipt_2),
            )
            .expect_err("commit com cabeça desatualizada deve falhar");
        assert!(matches!(
            stale_err,
            RoutingError::StaleChainHead {
                expected_len: 0,
                actual_len: 1,
            }
        ));
        assert_eq!(router.chain_len(), 1);

        // Reemitir o recibo contra a nova raiz (len == 1) com o MESMO `stale_nonce` deve ser aceito,
        // comprovando que a guarda de replay não registrou o nonce do commit rejeitado.
        let fresh_root_2 = router.preview_next_root(in_2, out_2);
        let fresh_receipt_2 = signer
            .issue_receipt(
                "sess-afir-race",
                2,
                TEST_TS,
                stale_nonce,
                "bafk2-llama3",
                in_2,
                out_2,
                fresh_root_2,
            )
            .expect("valid fresh receipt 2");
        let env2 = router
            .route_inference_async(
                "sess-afir-race",
                in_2,
                out_2,
                AttestationProof::Afir(fresh_receipt_2),
            )
            .await
            .expect(
                "recibo reemitido com o mesmo nonce deve passar pois o anterior foi descartado",
            );
        assert_eq!(env2.inference_root, fresh_root_2);
        assert_eq!(router.chain_len(), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn zkml_commits_directly_to_advanced_chain_head() {
        struct GatedZkmlBackend {
            started: Arc<std::sync::Barrier>,
            release: Arc<std::sync::Barrier>,
        }

        impl ZkmlBackend for GatedZkmlBackend {
            fn verify(
                &self,
                _proof: &ZkmlProof,
                _input_digest: &Digest32,
                _output_digest: &Digest32,
            ) -> Result<(), ZkmlError> {
                self.started.wait();
                self.release.wait();
                Ok(())
            }
        }

        let started = Arc::new(std::sync::Barrier::new(2));
        let release = Arc::new(std::sync::Barrier::new(2));
        let signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let router = Arc::new(
            SemanticInferenceRouter::with_verifiers(
                TeeQuoteVerifier::strict_default(),
                ZkmlVerifier::with_backend(GatedZkmlBackend {
                    started: Arc::clone(&started),
                    release: Arc::clone(&release),
                }),
            )
            .with_trusted_afir_keys(vec![signer.public_key().clone()]),
        );

        let zk_in = arkhe_core::hash_blake3(b"zk-in");
        let zk_out = arkhe_core::hash_blake3(b"zk-out");
        let zk_proof = ZkmlProof {
            proof_system: arkhe_spice::HALO2_IPA_PROOF_SYSTEM.into(),
            model_commitment: arkhe_core::hash_blake3(b"zk-model"),
            proof_bytes: vec![0xca, 0xfe],
        };

        let zk_router = Arc::clone(&router);
        let zk_task = tokio::spawn(async move {
            zk_router
                .route_inference_async(
                    "sess-zk-adv",
                    zk_in,
                    zk_out,
                    AttestationProof::Zkml(zk_proof),
                )
                .await
        });

        // Aguarda a verificação ZKML iniciar (após Fase 1 com chain_len == 0).
        tokio::task::spawn_blocking(move || started.wait())
            .await
            .expect("started barrier");

        // Enquanto ZKML verifica, um passo AFiR avança a cadeia para chain_len == 1.
        let afir_in = arkhe_core::hash_blake3(b"afir-mid-in");
        let afir_out = arkhe_core::hash_blake3(b"afir-mid-out");
        let afir_receipt =
            make_valid_afir_receipt(&router, &signer, "sess-afir-mid", afir_in, afir_out);
        router
            .route_inference_async(
                "sess-afir-mid",
                afir_in,
                afir_out,
                AttestationProof::Afir(afir_receipt),
            )
            .await
            .expect("AFiR deve efetivar enquanto ZKML verifica");
        assert_eq!(router.chain_len(), 1);

        // Libera ZKML; como não depende de candidate_root, efetiva diretamente na cabeça atual (len == 2).
        tokio::task::spawn_blocking(move || release.wait())
            .await
            .expect("release barrier");

        let zk_env = zk_task
            .await
            .expect("zk join")
            .expect("ZKML deve efetivar diretamente na cabeça atual");
        assert_eq!(zk_env.route, ProvenanceRoute::ZkmlCertified);
        assert_eq!(router.chain_len(), 2);
        assert_eq!(zk_env.inference_root, router.current_inference_root());
    }
}

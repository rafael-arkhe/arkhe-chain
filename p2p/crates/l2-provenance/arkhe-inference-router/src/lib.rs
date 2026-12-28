use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use arkhe_afir::verifier::{
    AfirReplayGuard, AfirReplayRecordDelta, AfirReplaySnapshot, AfirVerifier, ReplayPolicy,
    VerificationError as AfirVerificationError,
};
use arkhe_afir::AfirReceipt;
use arkhe_core::Digest32;
use arkhe_crypto::MlDsa65PublicKey;
use arkhe_spice::{
    InferenceChain, InferenceChainError, InferenceStepNode, TeeQuote, TeeQuoteVerifier,
    TeeVerificationError, TeeVerifierBackend, VerifiedTeeAttestation, ZkmlError, ZkmlProof,
    ZkmlVerifier,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct RoutedInferenceEnvelope {
    pub route: ProvenanceRoute,
    pub session_id: String,
    pub inference_root: Digest32,
    pub proof: VerifiedProofArtifact,
}

/// Limite padrão fail-closed de passos persistidos na `InferenceChain` enquanto o schema
/// SQLite WAL reescreve o blob completo em `omninode_router_state` (`O(min(N, MAX) + S)`).
pub const MAX_PERSISTED_CHAIN_STEPS: usize = 16_384;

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

    #[error("Cabeça da InferenceChain avançou durante a verificação: esperado comprimento {expected_chain_len}, atual {actual_chain_len}")]
    StaleChainHead {
        expected_chain_len: usize,
        actual_chain_len: usize,
    },

    #[error("Capacidade máxima da InferenceChain persistida excedida (fail-closed): teto de {max_steps} passos")]
    ChainCapacityExceeded { max_steps: usize },

    #[error("Estado persistido da InferenceChain corrompido ou adulterado: {0}")]
    CorruptedPersistedChain(#[from] InferenceChainError),

    #[error("Falha fail-closed ao reverter delta em memória do roteador: {reason}")]
    RollbackFailed { reason: String },
}

/// Estado persistível do [`SemanticInferenceRouter`] combinando os passos da `InferenceChain`
/// e o instantâneo de nonces vistos do [`AfirReplayGuard`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouterPersistedState {
    pub chain: InferenceChain,
    pub replay_snapshot: AfirReplaySnapshot,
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

/// Delta incremental capturado por [`SemanticInferenceRouter::commit_verified_delta`]
/// para persistência append-only `O(1)` e rollback `O(log N)` em caso de falha de disco.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouterCommitDelta {
    step: InferenceStepNode,
    previous_frontier: Vec<Option<Digest32>>,
    replay_delta: Option<AfirReplayRecordDelta>,
}

impl RouterCommitDelta {
    /// Retorna o passo recém-inserido na `InferenceChain`.
    pub fn step(&self) -> &InferenceStepNode {
        &self.step
    }

    /// Retorna `(session_id, nonce)` registrado no `AfirReplayGuard`, quando aplicável.
    pub fn replay_nonce(&self) -> Option<(&str, [u8; 16])> {
        self.replay_delta
            .as_ref()
            .map(|d| (d.session_id.as_str(), d.nonce))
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

struct RouterState {
    chain: InferenceChain,
    replay_guard: Option<AfirReplayGuard>,
}

pub struct SemanticInferenceRouter {
    tee_verifier: Arc<dyn TeeVerifierBackend>,
    zkml_verifier: Arc<ZkmlVerifier>,
    trusted_afir_keys: Arc<[MlDsa65PublicKey]>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    max_chain_steps: usize,
    state: RwLock<RouterState>,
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
            max_chain_steps: MAX_PERSISTED_CHAIN_STEPS,
            state: Self::new_state(),
        }
    }

    /// Cria um roteador configurado com verificação Intel TDX estrita e o backend
    /// somente-verificador Halo2-KZG BN256 vinculado ao SRS de cerimônia e ao registro de modelos.
    #[cfg(feature = "zkml-halo2")]
    pub fn with_halo2_kzg(
        tee_verifier: impl TeeVerifierBackend + 'static,
        srs: arkhe_spice_halo2::Halo2CeremonySrs,
        registry: arkhe_spice_halo2::Halo2ModelRegistry,
    ) -> Result<Self, ZkmlError> {
        Ok(Self {
            tee_verifier: Arc::new(tee_verifier),
            zkml_verifier: Arc::new(arkhe_spice_halo2::halo2_zkml_verifier(srs, registry)?),
            trusted_afir_keys: Arc::from([]),
            clock: Arc::new(system_unix_secs),
            max_chain_steps: MAX_PERSISTED_CHAIN_STEPS,
            state: Self::new_state(),
        })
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
            max_chain_steps: MAX_PERSISTED_CHAIN_STEPS,
            state: Self::new_state(),
        }
    }

    /// Cria um roteador configurado com verificação Intel TDX e o backend composto
    /// Halo2-KZG (SRS de cerimônia + registro de modelos) + RISC0-STARK.
    #[cfg(all(feature = "zkml-halo2", feature = "zkml-risc0"))]
    pub fn with_composite_zkml(
        tee_verifier: impl TeeVerifierBackend + 'static,
        srs: arkhe_spice_halo2::Halo2CeremonySrs,
        registry: arkhe_spice_halo2::Halo2ModelRegistry,
        allowed_image_ids: Vec<Digest32>,
    ) -> Result<Self, ZkmlError> {
        Ok(Self {
            tee_verifier: Arc::new(tee_verifier),
            zkml_verifier: Arc::new(arkhe_spice_halo2::composite_zkml_verifier(
                srs,
                registry,
                allowed_image_ids,
            )?),
            trusted_afir_keys: Arc::from([]),
            clock: Arc::new(system_unix_secs),
            max_chain_steps: MAX_PERSISTED_CHAIN_STEPS,
            state: Self::new_state(),
        })
    }
    pub fn with_verifiers(tee_verifier: TeeQuoteVerifier, zkml_verifier: ZkmlVerifier) -> Self {
        Self {
            tee_verifier: Arc::new(tee_verifier),
            zkml_verifier: Arc::new(zkml_verifier),
            trusted_afir_keys: Arc::from([]),
            clock: Arc::new(system_unix_secs),
            max_chain_steps: MAX_PERSISTED_CHAIN_STEPS,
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
            max_chain_steps: MAX_PERSISTED_CHAIN_STEPS,
            state: Self::new_state(),
        }
    }

    /// Configura o teto explícito fail-closed de passos aceitos na `InferenceChain`.
    pub fn with_max_chain_steps(mut self, max_steps: usize) -> Self {
        self.max_chain_steps = max_steps;
        self
    }

    /// Retorna o teto explícito fail-closed de passos configurados para a `InferenceChain`.
    pub fn max_chain_steps(&self) -> usize {
        self.max_chain_steps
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
        let state = self.read_state();
        PreparedVerification {
            expected_chain_len: state.chain.len(),
            candidate_root: state.chain.preview_append_root(input_digest, output_digest),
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
        self.commit_verified_delta(expected_chain_len, input_digest, output_digest, verified)
            .map(|(envelope, _)| envelope)
    }

    /// Confirma atomicamente uma inferência verificada retornando o envelope e um
    /// [`RouterCommitDelta`] (`O(log N)` de fronteira + `O(1)` de passo/nonce) para
    /// persistência incremental e rollback fail-closed.
    pub fn commit_verified_delta(
        &self,
        expected_chain_len: usize,
        input_digest: Digest32,
        output_digest: Digest32,
        verified: VerifiedInference,
    ) -> Result<(RoutedInferenceEnvelope, RouterCommitDelta), RoutingError> {
        let is_root_bound = verified.proof.is_root_bound();
        let mut state = self.write_state();

        if state.chain.len() >= self.max_chain_steps {
            return Err(RoutingError::ChainCapacityExceeded {
                max_steps: self.max_chain_steps,
            });
        }

        if is_root_bound && state.chain.len() != expected_chain_len {
            return Err(RoutingError::StaleChainHead {
                expected_chain_len,
                actual_chain_len: state.chain.len(),
            });
        }

        let mut replay_delta = None;
        if let VerifiedProofArtifact::Afir(ref receipt) = verified.proof {
            if let Some(ref mut guard) = state.replay_guard {
                let now_secs = (self.clock)();
                replay_delta = Some(guard.check_and_record_with_delta(receipt, now_secs)?);
            }
        }

        let previous_frontier = state.chain.frontier_snapshot();
        let committed_root = state.chain.append_step(input_digest, output_digest);
        let step = state
            .chain
            .steps()
            .last()
            .cloned()
            .expect("InferenceChain acabou de receber um passo");

        Ok((
            RoutedInferenceEnvelope {
                route: verified.route,
                session_id: verified.session_id,
                inference_root: committed_root,
                proof: verified.proof,
            },
            RouterCommitDelta {
                step,
                previous_frontier,
                replay_delta,
            },
        ))
    }

    /// Reverte em `O(log N)` o último passo e o nonce AFiR capturados por
    /// [`Self::commit_verified_delta`] em modo fail-closed.
    pub fn rollback_commit_delta(&self, delta: RouterCommitDelta) -> Result<(), RoutingError> {
        let mut state = self.write_state();

        if state.chain.steps().last() != Some(&delta.step) {
            return Err(RoutingError::RollbackFailed {
                reason: format!(
                    "cauda da InferenceChain diverge do passo {} esperado no delta de rollback",
                    delta.step.step_index()
                ),
            });
        }

        state
            .chain
            .pop_last_step_with_frontier(delta.previous_frontier)?;

        if let Some(replay_delta) = delta.replay_delta {
            let Some(ref mut guard) = state.replay_guard else {
                return Err(RoutingError::RollbackFailed {
                    reason: "AfirReplayGuard ausente durante reversão de nonce".to_string(),
                });
            };
            if !guard.rollback_recorded_delta(replay_delta) {
                return Err(RoutingError::RollbackFailed {
                    reason: "janela de nonces do AfirReplayGuard divergiu durante rollback"
                        .to_string(),
                });
            }
        }

        Ok(())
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

        if state.chain.len() >= self.max_chain_steps {
            return Err(RoutingError::ChainCapacityExceeded {
                max_steps: self.max_chain_steps,
            });
        }

        if is_root_bound && state.chain.len() != expected_chain_len {
            return Err(RoutingError::StaleChainHead {
                expected_chain_len,
                actual_chain_len: state.chain.len(),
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
        let (candidate_root, expected_chain_len) =
            self.preview_next_root_with_len(input_digest, output_digest);

        // Fase 2: verificação sem manter nenhuma trava
        let (route, verified_artifact, is_root_bound) = match proof {
            AttestationProof::Afir(receipt) => {
                verify_afir_offline_bindings(
                    &self.trusted_afir_keys,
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
        let prepared = self.prepare_verification(input_digest, output_digest);
        let expected_chain_len = prepared.expected_chain_len();
        let candidate_root = prepared.candidate_root();
        let verified =
            verify_prepared_async(prepared, session_id, input_digest, output_digest, proof).await?;
        let is_root_bound = verified.proof().is_root_bound();
        let envelope =
            self.commit_verified(expected_chain_len, input_digest, output_digest, verified)?;
        if is_root_bound {
            debug_assert_eq!(envelope.inference_root, candidate_root);
        }
        Ok(envelope)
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
        self.read_state().chain.cached_root()
    }

    pub fn chain_len(&self) -> usize {
        self.read_state().chain.len()
    }

    /// Captura atomicamente `(inference_root, chain_len)` sob a mesma trava compartilhada de leitura
    /// em `O(log N)` tempo e `O(1)` espaço via fronteira incremental (`cached_root`).
    pub fn chain_snapshot(&self) -> (Digest32, usize) {
        let state = self.read_state();
        (state.chain.cached_root(), state.chain.len())
    }

    /// Exporta atomicamente a `InferenceChain` e o instantâneo de nonces do `AfirReplayGuard`
    /// sob a mesma trava compartilhada de leitura para persistência durável.
    pub fn export_persisted_state(&self) -> RouterPersistedState {
        let state = self.read_state();
        RouterPersistedState {
            chain: state.chain.clone(),
            replay_snapshot: state
                .replay_guard
                .as_ref()
                .map(AfirReplayGuard::snapshot)
                .unwrap_or_default(),
        }
    }

    /// Restaura `InferenceChain` e `AfirReplaySnapshot` em modo fail-closed durante a
    /// inicialização do roteador.
    ///
    /// Valida `state.chain.verify_steps_integrity()` antes de aplicar qualquer mutação;
    /// caso a cadeia esteja corrompida, retorna [`RoutingError::CorruptedPersistedChain`].
    pub fn restore_persisted_state(
        self,
        state: RouterPersistedState,
    ) -> Result<Self, RoutingError> {
        self.replace_persisted_state(state)?;
        Ok(self)
    }

    /// Substitui atomicamente `InferenceChain` e `AfirReplayGuard` por `state` em modo
    /// fail-closed (validando capacidade `max_chain_steps` e `verify_steps_integrity()` antes de
    /// mutar o estado em memória e reconstruindo a fronteira incremental para leituras `O(log N)`).
    pub fn replace_persisted_state(
        &self,
        mut state: RouterPersistedState,
    ) -> Result<(), RoutingError> {
        if state.chain.len() > self.max_chain_steps {
            return Err(RoutingError::ChainCapacityExceeded {
                max_steps: self.max_chain_steps,
            });
        }
        state.chain.verify_steps_integrity()?;
        state.chain.rebuild_frontier();

        let mut locked = self.write_state();
        locked.chain = state.chain;

        if let Some(existing_guard) = locked.replay_guard.as_ref() {
            let mut restored_guard = AfirReplayGuard::new(existing_guard.policy().clone());
            restored_guard.merge_snapshot(&state.replay_snapshot);
            locked.replay_guard = Some(restored_guard);
        } else if !state.replay_snapshot.sessions.is_empty() {
            let mut restored_guard = AfirReplayGuard::new(ReplayPolicy::default());
            restored_guard.merge_snapshot(&state.replay_snapshot);
            locked.replay_guard = Some(restored_guard);
        }

        Ok(())
    }
}

impl Default for SemanticInferenceRouter {
    fn default() -> Self {
        Self::new()
    }
}

fn verify_afir_offline_bindings(
    trusted_afir_keys: &[MlDsa65PublicKey],
    receipt: &AfirReceipt,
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
            verify_afir_offline_bindings(
                &prepared.trusted_afir_keys,
                &receipt,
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

    #[cfg(feature = "zkml-halo2")]
    mod router_halo2_fixture {
        use arkhe_core::Digest32;
        use arkhe_spice::ZkmlProof;
        use arkhe_spice_halo2::halo2_axiom::circuit::{Layouter, SimpleFloorPlanner, Value};
        use arkhe_spice_halo2::halo2_axiom::halo2curves::bn256::{Bn256, Fr, G1Affine};
        use arkhe_spice_halo2::halo2_axiom::plonk::{
            create_proof, keygen_pk, keygen_vk, Advice, Circuit, Column, ConstraintSystem,
            Error as PlonkError, Fixed, Instance, Selector,
        };
        use arkhe_spice_halo2::halo2_axiom::poly::kzg::commitment::{
            KZGCommitmentScheme, ParamsKZG,
        };
        use arkhe_spice_halo2::halo2_axiom::poly::kzg::multiopen::ProverSHPLONK;
        use arkhe_spice_halo2::halo2_axiom::poly::Rotation;
        use arkhe_spice_halo2::halo2_axiom::transcript::{
            Blake2bWrite, Challenge255, TranscriptWriterBuffer,
        };
        use arkhe_spice_halo2::halo2_axiom::SerdeFormat;
        use arkhe_spice_halo2::{
            encode_halo2_kzg_v3_proof, halo2_public_instances, Halo2CeremonySrs,
            Halo2ModelArtifact, Halo2ModelRegistry, Halo2VerifiedArtifact,
        };
        use rand::rngs::StdRng;
        use rand::SeedableRng;

        const TEST_K: u32 = 5;

        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct LinearParams {
            pub w0: u64,
            pub w1: u64,
            pub bias: u64,
        }

        impl Default for LinearParams {
            fn default() -> Self {
                Self {
                    w0: 7,
                    w1: 11,
                    bias: 5,
                }
            }
        }

        #[derive(Clone, Debug)]
        pub struct LinearConfig {
            a: Column<Advice>,
            b: Column<Advice>,
            c: Column<Advice>,
            fixed: Column<Fixed>,
            s_mac: Selector,
            instance: Column<Instance>,
        }

        /// Circuito de teste de camada linear quantizada `y = w0*x0 + w1*x1 + bias`.
        #[derive(Clone)]
        pub struct RouterLinearCircuit {
            pub params: LinearParams,
            pub x0: u64,
            pub x1: u64,
        }

        fn u128_pair_digest(lo: u128, hi: u128) -> Digest32 {
            let mut b = [0u8; 32];
            b[..16].copy_from_slice(&lo.to_le_bytes());
            b[16..].copy_from_slice(&hi.to_le_bytes());
            Digest32(b)
        }

        impl RouterLinearCircuit {
            pub fn digests(
                params: &LinearParams,
                x0: u64,
                x1: u64,
            ) -> (Digest32, Digest32, Digest32) {
                let m_lo = (params.w0 as u128) + ((params.w1 as u128) << 32);
                let m_hi = params.bias as u128;
                let i_lo = x0 as u128;
                let i_hi = x1 as u128;
                let y = (params.w0 as u128) * (x0 as u128)
                    + (params.w1 as u128) * (x1 as u128)
                    + (params.bias as u128);
                let o_lo = y;
                let o_hi = y + (params.bias as u128);
                (
                    u128_pair_digest(m_lo, m_hi),
                    u128_pair_digest(i_lo, i_hi),
                    u128_pair_digest(o_lo, o_hi),
                )
            }
        }

        impl Circuit<Fr> for RouterLinearCircuit {
            type Config = LinearConfig;
            type FloorPlanner = SimpleFloorPlanner;
            type Params = LinearParams;

            fn without_witnesses(&self) -> Self {
                Self {
                    params: self.params.clone(),
                    x0: 0,
                    x1: 0,
                }
            }

            fn params(&self) -> Self::Params {
                self.params.clone()
            }

            fn configure_with_params(
                meta: &mut ConstraintSystem<Fr>,
                _params: Self::Params,
            ) -> Self::Config {
                let a = meta.advice_column();
                let b = meta.advice_column();
                let c = meta.advice_column();
                let fixed = meta.fixed_column();
                let instance = meta.instance_column();
                let s_mac = meta.selector();

                meta.enable_equality(a);
                meta.enable_equality(b);
                meta.enable_equality(c);
                meta.enable_equality(fixed);
                meta.enable_equality(instance);

                // c = a * fixed + b
                meta.create_gate("linear_mac", |meta| {
                    let s = meta.query_selector(s_mac);
                    let a = meta.query_advice(a, Rotation::cur());
                    let b = meta.query_advice(b, Rotation::cur());
                    let c = meta.query_advice(c, Rotation::cur());
                    let f = meta.query_fixed(fixed, Rotation::cur());
                    vec![s * (a * f + b - c)]
                });

                LinearConfig {
                    a,
                    b,
                    c,
                    fixed,
                    s_mac,
                    instance,
                }
            }

            fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
                Self::configure_with_params(meta, Self::Params::default())
            }

            fn synthesize(
                &self,
                config: Self::Config,
                mut layouter: impl Layouter<Fr>,
            ) -> Result<(), PlonkError> {
                let cells = layouter.assign_region(
                    || "router_linear_layer",
                    |mut region| {
                        let w0 = Fr::from(self.params.w0);
                        let w1 = Fr::from(self.params.w1);
                        let bias = Fr::from(self.params.bias);
                        let x0 = Fr::from(self.x0);
                        let x1 = Fr::from(self.x1);

                        // Row 0: t0 = x0 * w0 + bias
                        config.s_mac.enable(&mut region, 0)?;
                        let x0_c = region.assign_advice(config.a, 0, Value::known(x0));
                        let b0_c = region.assign_advice(config.b, 0, Value::known(bias));
                        let bias_fixed = region.assign_fixed(config.fixed, 4, bias);
                        region.constrain_equal(b0_c.cell(), bias_fixed);
                        region.assign_fixed(config.fixed, 0, w0);
                        let t0_val = x0 * w0 + bias;
                        let t0 = region.assign_advice(config.c, 0, Value::known(t0_val));

                        // Row 1: y = x1 * w1 + t0
                        config.s_mac.enable(&mut region, 1)?;
                        let x1_c = region.assign_advice(config.a, 1, Value::known(x1));
                        t0.copy_advice(&mut region, config.b, 1);
                        region.assign_fixed(config.fixed, 1, w1);
                        let y_val = x1 * w1 + t0_val;
                        let y_c = region.assign_advice(config.c, 1, Value::known(y_val));

                        // Row 2: o_hi = y * 1 + bias
                        config.s_mac.enable(&mut region, 2)?;
                        y_c.copy_advice(&mut region, config.a, 2);
                        b0_c.copy_advice(&mut region, config.b, 2);
                        region.assign_fixed(config.fixed, 2, Fr::one());
                        let o_hi_c = region.assign_advice(config.c, 2, Value::known(y_val + bias));

                        let m_lo =
                            region.assign_fixed(config.fixed, 3, w0 + Fr::from(1u64 << 32) * w1);

                        Ok([
                            m_lo,
                            bias_fixed,
                            x0_c.cell(),
                            x1_c.cell(),
                            y_c.cell(),
                            o_hi_c.cell(),
                        ])
                    },
                )?;
                for (row, cell) in cells.into_iter().enumerate() {
                    layouter.constrain_instance(cell, config.instance, row);
                }
                Ok(())
            }
        }

        pub fn build_verified_fixture(
            params: LinearParams,
            x0: u64,
            x1: u64,
        ) -> (
            Halo2CeremonySrs,
            Halo2ModelRegistry,
            ZkmlProof,
            Digest32,
            Digest32,
            Digest32,
        ) {
            let rng = StdRng::from_seed([0x77; 32]);
            let params_kzg = ParamsKZG::<Bn256>::setup(TEST_K, rng);
            let mut srs_bytes = Vec::new();
            params_kzg
                .write_custom(&mut srs_bytes, SerdeFormat::RawBytes)
                .unwrap();
            let srs_digest = Halo2ModelArtifact::compute_srs_digest(&srs_bytes);
            let srs = Halo2CeremonySrs::from_bytes(&srs_bytes, srs_digest).unwrap();

            let empty = RouterLinearCircuit {
                params: params.clone(),
                x0: 0,
                x1: 0,
            };
            let vk = keygen_vk(&params_kzg, &empty).unwrap();
            let vk_bytes = vk.to_bytes(SerdeFormat::RawBytes);
            let vk_digest = Halo2ModelArtifact::compute_vk_digest(&vk_bytes);
            let pk = keygen_pk(&params_kzg, vk, &empty).unwrap();

            let (model_commitment, in_d, out_d) = RouterLinearCircuit::digests(&params, x0, x1);
            let artifact = Halo2ModelArtifact {
                model_commitment,
                vk_digest,
                vk_bytes,
                circuit_k: TEST_K,
                srs_digest,
            };
            let verified = Halo2VerifiedArtifact::from_artifact::<RouterLinearCircuit>(
                &artifact,
                params.clone(),
            )
            .unwrap();
            let registry = Halo2ModelRegistry::new(vec![verified]).unwrap();

            let circuit = RouterLinearCircuit { params, x0, x1 };
            let instances = halo2_public_instances(&model_commitment, &in_d, &out_d);
            let instance_slices: &[&[Fr]] = &[&instances];
            let mut transcript = Blake2bWrite::<_, G1Affine, Challenge255<_>>::init(Vec::new());
            create_proof::<
                KZGCommitmentScheme<Bn256>,
                ProverSHPLONK<'_, Bn256>,
                Challenge255<G1Affine>,
                _,
                Blake2bWrite<Vec<u8>, G1Affine, Challenge255<G1Affine>>,
                _,
            >(
                &params_kzg,
                &pk,
                &[circuit],
                &[instance_slices],
                StdRng::from_seed([0x88; 32]),
                &mut transcript,
            )
            .unwrap();
            let proof =
                encode_halo2_kzg_v3_proof(model_commitment, vk_digest, &transcript.finalize())
                    .unwrap();

            (srs, registry, proof, model_commitment, in_d, out_d)
        }
    }

    #[cfg(feature = "zkml-halo2")]
    #[tokio::test]
    async fn dual_tee_zkml_enforces_both_layers_and_accepts_valid_composite_proof() {
        let (srs, registry, valid_zkml, _model_commit, in_d, out_d) =
            router_halo2_fixture::build_verified_fixture(
                router_halo2_fixture::LinearParams::default(),
                4,
                9,
            );
        let router =
            SemanticInferenceRouter::with_halo2_kzg(TestVerifiedTdxBackend, srs.clone(), registry)
                .expect("router Halo2 deve inicializar");
        let candidate_root = router.preview_next_root(in_d, out_d);

        let valid_tee = TeeQuote {
            vendor: INTEL_TDX_VENDOR.into(),
            enclave_measurement: arkhe_core::hash_blake3(b"mrtd"),
            report_data: candidate_root,
            raw_quote: b"VALID_TEST_TDX_QUOTE".to_vec(),
        };

        // Registro vazio DEVE falhar de forma fechada mesmo com TEE válido + prova Halo2-KZG válida
        let empty_registry_router = SemanticInferenceRouter::with_halo2_kzg(
            TestVerifiedTdxBackend,
            srs.clone(),
            arkhe_spice_halo2::Halo2ModelRegistry::empty(),
        )
        .expect("router vazio inicializa em modo fail-closed");
        assert!(matches!(
            empty_registry_router
                .route_critical_inference_async(
                    "sess-crit",
                    in_d,
                    out_d,
                    AttestationProof::DualTeeZkml {
                        tee_quote: valid_tee.clone(),
                        zkml_proof: valid_zkml.clone(),
                    }
                )
                .await,
            Err(RoutingError::ZkmlVerification(
                ZkmlError::VerificationFailed { .. }
            ))
        ));
        assert_eq!(empty_registry_router.chain_len(), 0);

        // Prova de camada única (TEE ou ZKML isolado) DEVE ser rejeitada na rota crítica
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
                    AttestationProof::Zkml(valid_zkml.clone())
                )
                .await,
            Err(RoutingError::CriticalRouteRequiresDualProof)
        ));
        assert_eq!(router.chain_len(), 0);

        // TEE válido + ZKML adulterado DEVE falhar de forma fechada sem mutar a cadeia
        let mut bad_zkml = valid_zkml.clone();
        let last_idx = bad_zkml.proof_bytes.len() - 1;
        bad_zkml.proof_bytes[last_idx] ^= 0xFF;
        assert!(matches!(
            router
                .route_critical_inference_async(
                    "sess-crit-halo2",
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

        // TEE forjado + ZKML válido DEVE falhar de forma fechada sem mutar a cadeia
        let mut bad_tee = valid_tee.clone();
        bad_tee.raw_quote = b"FORGED_TDX".to_vec();
        assert!(matches!(
            router
                .route_critical_inference_async(
                    "sess-crit",
                    in_d,
                    out_d,
                    AttestationProof::DualTeeZkml {
                        tee_quote: bad_tee,
                        zkml_proof: valid_zkml.clone(),
                    }
                )
                .await,
            Err(RoutingError::TeeVerification(_))
        ));
        assert_eq!(router.chain_len(), 0);

        // Registro com outro modelo não vinculado ao model_commitment da prova DEVE falhar
        let (other_srs, other_registry, _, _, _, _) = router_halo2_fixture::build_verified_fixture(
            router_halo2_fixture::LinearParams {
                w0: 2,
                w1: 3,
                bias: 1,
            },
            4,
            9,
        );
        let untrusted_model_router = SemanticInferenceRouter::with_halo2_kzg(
            TestVerifiedTdxBackend,
            other_srs,
            other_registry,
        )
        .expect("router com outro modelo inicializa");
        assert!(matches!(
            untrusted_model_router
                .route_critical_inference_async(
                    "sess-crit",
                    in_d,
                    out_d,
                    AttestationProof::DualTeeZkml {
                        tee_quote: valid_tee.clone(),
                        zkml_proof: valid_zkml.clone(),
                    }
                )
                .await,
            Err(RoutingError::ZkmlVerification(
                ZkmlError::VerificationFailed { .. }
            ))
        ));
        assert_eq!(untrusted_model_router.chain_len(), 0);

        // TEE válido + prova real Halo2-KZG v3 válida DEVE ter sucesso e avançar a cadeia
        let env = router
            .route_critical_inference_async(
                "sess-crit",
                in_d,
                out_d,
                AttestationProof::DualTeeZkml {
                    tee_quote: valid_tee,
                    zkml_proof: valid_zkml,
                },
            )
            .await
            .expect("valid DualTeeZkml proof must succeed");

        assert_eq!(env.route, ProvenanceRoute::DualTeeZkml);
        assert_eq!(env.inference_root, candidate_root);
        assert!(matches!(
            env.proof,
            VerifiedProofArtifact::DualTeeZkml { .. }
        ));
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
            proof_system: arkhe_spice::HALO2_PROOF_SYSTEM.into(),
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
            )) if proof_system == arkhe_spice::HALO2_PROOF_SYSTEM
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

    #[cfg(all(feature = "zkml-halo2", feature = "zkml-risc0"))]
    #[tokio::test]
    async fn dual_tee_zkml_composite_router_enforces_both_proof_systems() {
        let (srs, registry, valid_halo2, model_commit, in_d, out_d) =
            router_halo2_fixture::build_verified_fixture(
                router_halo2_fixture::LinearParams::default(),
                5,
                6,
            );
        let allowed_image_id = arkhe_core::hash_blake3(b"risc0-guest-image");
        let router = SemanticInferenceRouter::with_composite_zkml(
            TestVerifiedTdxBackend,
            srs,
            registry,
            vec![allowed_image_id],
        )
        .expect("roteador composto deve inicializar");

        let candidate_root = router.preview_next_root(in_d, out_d);

        let valid_tee = TeeQuote {
            vendor: INTEL_TDX_VENDOR.into(),
            enclave_measurement: arkhe_core::hash_blake3(b"mrtd"),
            report_data: candidate_root,
            raw_quote: b"VALID_TEST_TDX_QUOTE".to_vec(),
        };

        // 1. Selo RISC0 forjado é rejeitado sem mutar a cadeia.
        let forged_risc0 = ZkmlProof {
            proof_system: arkhe_spice::RISC0_PROOF_SYSTEM.into(),
            model_commitment: model_commit,
            proof_bytes: b"ARKHE-RISC0-v1forged".to_vec(),
        };
        assert!(matches!(
            router
                .route_critical_inference_async(
                    "sess-comp-bad-risc0",
                    in_d,
                    out_d,
                    AttestationProof::DualTeeZkml {
                        tee_quote: valid_tee.clone(),
                        zkml_proof: forged_risc0,
                    }
                )
                .await,
            Err(RoutingError::ZkmlVerification(
                ZkmlError::VerificationFailed { .. }
            ))
        ));
        assert_eq!(router.chain_len(), 0);

        // 2. Prova Halo2-KZG BN256 real com TEE válido é aceita e avança a cadeia.
        let env = router
            .route_critical_inference_async(
                "sess-comp-ok-halo2",
                in_d,
                out_d,
                AttestationProof::DualTeeZkml {
                    tee_quote: valid_tee,
                    zkml_proof: valid_halo2,
                },
            )
            .await
            .expect("roteador composto deve aceitar DualTeeZkml com Halo2-KZG real");
        assert_eq!(env.route, ProvenanceRoute::DualTeeZkml);
        assert_eq!(env.inference_root, candidate_root);
        assert_eq!(router.chain_len(), 1);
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
            proof_system: arkhe_spice::HALO2_PROOF_SYSTEM.into(),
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
            )) if proof_system == arkhe_spice::HALO2_PROOF_SYSTEM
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
                expected_chain_len: 0,
                actual_chain_len: 1,
            })
        ));
        assert_eq!(router.chain_len(), 1);
        assert_eq!(router.current_inference_root(), root_after_first);

        assert!(matches!(
            router.commit_verified(0, in_dual, out_dual, v_dual),
            Err(RoutingError::StaleChainHead {
                expected_chain_len: 0,
                actual_chain_len: 1,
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

        let in_a = arkhe_core::hash_blake3(b"prompt-a");
        let out_a = arkhe_core::hash_blake3(b"out-a");
        let in_b = arkhe_core::hash_blake3(b"prompt-b");
        let out_b = arkhe_core::hash_blake3(b"out-b");

        let prep_a = router.prepare_verification(in_a, out_a);
        let prep_b = router.prepare_verification(in_b, out_b);
        let root_a = prep_a.candidate_root;
        let root_b = prep_b.candidate_root;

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
            verify_prepared_async(
                prep_a,
                "sess-a",
                in_a,
                out_a,
                AttestationProof::Afir(receipt_a)
            ),
            verify_prepared_async(prep_b, "sess-b", in_b, out_b, AttestationProof::Tee(tee_b)),
        )
        .expect("both proofs should verify lock-free");

        // First commit succeeds at chain_len == 0
        let env_a = router
            .commit_verified(0, in_a, out_a, art_a)
            .expect("first commit must succeed");
        assert_eq!(env_a.inference_root, root_a);
        assert_eq!(router.chain_len(), 1);

        // Second root-bound commit with stale expected_chain_len == 0 MUST fail closed
        let err = router
            .commit_verified(0, in_b, out_b, art_b)
            .expect_err("stale root-bound commit must fail");
        assert!(matches!(
            err,
            RoutingError::StaleChainHead {
                expected_chain_len: 0,
                actual_chain_len: 1,
            }
        ));
        assert_eq!(router.chain_len(), 1);
        assert_eq!(router.current_inference_root(), root_a);

        // Non-root-bound ZKML artifact verified earlier STILL commits cleanly after chain advance
        let model_commit = arkhe_core::hash_blake3(b"model-zk");
        let zkml_proof = TestVerifiedZkmlBackend::make_test_proof(&model_commit, &in_b, &out_b);
        let prep_zk = router.prepare_verification(in_b, out_b);
        let art_zk = verify_prepared_async(
            prep_zk,
            "sess-zk",
            in_b,
            out_b,
            AttestationProof::Zkml(zkml_proof),
        )
        .await
        .expect("zkml verify");
        let env_zk = router
            .commit_verified(0, in_b, out_b, art_zk)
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
        let in_d = arkhe_core::hash_blake3(b"dual-in");
        let out_d = arkhe_core::hash_blake3(b"dual-out");
        let model_commit = arkhe_core::hash_blake3(b"dual-model");
        let prepared = router.prepare_verification(in_d, out_d);
        let candidate_root = prepared.candidate_root;

        let tee_quote = TeeQuote {
            vendor: INTEL_TDX_VENDOR.into(),
            enclave_measurement: arkhe_core::hash_blake3(b"mrtd"),
            report_data: candidate_root,
            raw_quote: b"VALID_TEST_TDX_QUOTE".to_vec(),
        };
        let zkml_proof = TestVerifiedZkmlBackend::make_test_proof(&model_commit, &in_d, &out_d);

        let artifact = verify_prepared_async(
            prepared,
            "sess-dual-overlap",
            in_d,
            out_d,
            AttestationProof::DualTeeZkml {
                tee_quote,
                zkml_proof,
            },
        )
        .await
        .expect("concurrent DualTeeZkml must succeed");

        assert_eq!(artifact.route, ProvenanceRoute::DualTeeZkml);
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
                    proof_system: arkhe_spice::HALO2_PROOF_SYSTEM.into(),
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
            proof_system: arkhe_spice::HALO2_PROOF_SYSTEM.into(),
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
                expected_chain_len: 0,
                actual_chain_len: 1,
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
                expected_chain_len: 0,
                actual_chain_len: 1,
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
            proof_system: arkhe_spice::HALO2_PROOF_SYSTEM.into(),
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

    #[test]
    fn export_and_restore_persisted_state_preserves_chain_and_blocks_afir_replay() {
        let signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let policy = ReplayPolicy::new(16, 16, 60, 10);
        let router = SemanticInferenceRouter::new()
            .with_trusted_afir_keys(vec![signer.public_key().clone()])
            .with_replay_policy_and_clock(policy.clone(), || TEST_TS);

        let in_d = arkhe_core::hash_blake3(b"persist-in-1");
        let out_d = arkhe_core::hash_blake3(b"persist-out-1");
        let receipt = make_valid_afir_receipt(&router, &signer, "sess-persist", in_d, out_d);
        let expected_root = receipt.inference_root;

        router
            .route_inference(
                "sess-persist",
                in_d,
                out_d,
                AttestationProof::Afir(receipt.clone()),
            )
            .expect("recibo inicial deve rotear");

        let persisted = router.export_persisted_state();
        assert_eq!(persisted.chain.len(), 1);
        assert_eq!(
            persisted
                .replay_snapshot
                .sessions
                .get("sess-persist")
                .map(Vec::as_slice),
            Some(&[TEST_NONCE][..])
        );

        // Restaura em uma nova instância de roteador (simulando reinício do processo).
        let restored = SemanticInferenceRouter::new()
            .with_trusted_afir_keys(vec![signer.public_key().clone()])
            .with_replay_policy_and_clock(policy, || TEST_TS)
            .restore_persisted_state(persisted)
            .expect("estado íntegro deve ser restaurado");

        assert_eq!(restored.chain_len(), 1);
        assert_eq!(restored.current_inference_root(), expected_root);

        // Novo recibo vinculado à nova raiz mas reutilizando o mesmo nonce deve falhar por ReplayedNonce.
        let next_root = restored.preview_next_root(in_d, out_d);
        let replayed_nonce_receipt = signer
            .issue_receipt(
                "sess-persist",
                2,
                TEST_TS,
                TEST_NONCE,
                "bafk2-blake3-llama3-weights",
                in_d,
                out_d,
                next_root,
            )
            .expect("emitir recibo com nonce reutilizado");

        let err = restored
            .route_inference(
                "sess-persist",
                in_d,
                out_d,
                AttestationProof::Afir(replayed_nonce_receipt),
            )
            .expect_err("nonce restaurado deve bloquear replay");
        assert!(matches!(
            err,
            RoutingError::AfirVerification(AfirVerificationError::ReplayedNonce { ref session_id })
                if session_id == "sess-persist"
        ));
        assert_eq!(restored.chain_len(), 1);
    }

    #[test]
    fn restore_persisted_state_rejects_corrupted_chain_fail_closed() {
        let mut chain = InferenceChain::new();
        chain.append_step(
            arkhe_core::hash_blake3(b"corrupt-in"),
            arkhe_core::hash_blake3(b"corrupt-out"),
        );

        // Adultera o step_hash via serialização JSON para simular corrupção em disco.
        let mut json = serde_json::to_value(&chain).expect("serializar chain");
        json["steps"][0]["step_hash"] = serde_json::to_value(Digest32::ZERO).unwrap();
        let corrupted_chain: InferenceChain =
            serde_json::from_value(json).expect("desserializar chain adulterada");

        let err =
            match SemanticInferenceRouter::new().restore_persisted_state(RouterPersistedState {
                chain: corrupted_chain,
                replay_snapshot: AfirReplaySnapshot::default(),
            }) {
                Ok(_) => panic!("cadeia adulterada deve falhar fechado na restauração"),
                Err(err) => err,
            };
        assert!(matches!(
            err,
            RoutingError::CorruptedPersistedChain(InferenceChainError::StepHashMismatch { .. })
        ));
    }

    #[test]
    fn router_envelopes_and_persisted_state_reject_unknown_fields() {
        let root = arkhe_core::hash_blake3(b"f01-root");
        let quote = TeeQuote {
            vendor: INTEL_TDX_VENDOR.into(),
            enclave_measurement: arkhe_core::hash_blake3(b"f01-mr"),
            report_data: root,
            raw_quote: vec![0xAB; 16],
        };
        let zkml = ZkmlProof {
            proof_system: arkhe_spice::HALO2_PROOF_SYSTEM.into(),
            model_commitment: arkhe_core::hash_blake3(b"f01-model"),
            proof_bytes: vec![0xCD; 8],
        };
        let verified_tee = VerifiedTeeAttestation {
            vendor: INTEL_TDX_VENDOR.to_string(),
            quote_version: 4,
            report_kind: arkhe_tee::TdReportKind::Td10,
            mr_td: arkhe_tee::Digest48::from([0xaa; 48]),
            rtmrs: [arkhe_tee::Digest48::from([0x11; 48]); 4],
            report_data: arkhe_tee::ReportData64::from(arkhe_tee::derive_report_data(
                root.as_bytes(),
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
        };

        // 1. ProvenanceRoute rejeita variante desconhecida
        let route_err = serde_json::from_str::<ProvenanceRoute>("\"UnknownRoute\"")
            .expect_err("ProvenanceRoute deve rejeitar variante desconhecida");
        assert!(route_err.to_string().contains("unknown variant"));

        // 2. AttestationProof::DualTeeZkml rejeita campo desconhecido
        let mut proof_val = serde_json::to_value(AttestationProof::DualTeeZkml {
            tee_quote: quote,
            zkml_proof: zkml.clone(),
        })
        .expect("serializar AttestationProof");
        proof_val["DualTeeZkml"]
            .as_object_mut()
            .expect("objeto DualTeeZkml")
            .insert("rogue_field".into(), serde_json::json!(true));
        let proof_err = serde_json::from_value::<AttestationProof>(proof_val)
            .expect_err("AttestationProof deve rejeitar campo desconhecido");
        assert!(proof_err.to_string().contains("unknown field"));

        // 3. VerifiedProofArtifact::DualTeeZkml rejeita campo desconhecido
        let verified_artifact = VerifiedProofArtifact::DualTeeZkml {
            tee: Box::new(verified_tee),
            zkml,
        };
        let mut artifact_val =
            serde_json::to_value(&verified_artifact).expect("serializar VerifiedProofArtifact");
        artifact_val["DualTeeZkml"]
            .as_object_mut()
            .expect("objeto DualTeeZkml")
            .insert("rogue_field".into(), serde_json::json!(1));
        let artifact_err = serde_json::from_value::<VerifiedProofArtifact>(artifact_val)
            .expect_err("VerifiedProofArtifact deve rejeitar campo desconhecido");
        assert!(artifact_err.to_string().contains("unknown field"));

        // 4. RoutedInferenceEnvelope rejeita campo desconhecido no topo e no artefato aninhado
        let envelope = RoutedInferenceEnvelope {
            route: ProvenanceRoute::DualTeeZkml,
            session_id: "sess-f01".into(),
            inference_root: root,
            proof: verified_artifact,
        };
        let mut env_val =
            serde_json::to_value(&envelope).expect("serializar RoutedInferenceEnvelope");
        env_val
            .as_object_mut()
            .expect("objeto envelope")
            .insert("extra_envelope_field".into(), serde_json::json!("x"));
        let env_err = serde_json::from_value::<RoutedInferenceEnvelope>(env_val)
            .expect_err("RoutedInferenceEnvelope deve rejeitar campo desconhecido");
        assert!(env_err.to_string().contains("unknown field"));

        // 5. RouterPersistedState rejeita campo desconhecido no topo e em replay_snapshot
        let persisted = RouterPersistedState::default();
        let mut persisted_val =
            serde_json::to_value(&persisted).expect("serializar RouterPersistedState");
        persisted_val
            .as_object_mut()
            .expect("objeto RouterPersistedState")
            .insert("unexpected_state_field".into(), serde_json::json!(42));
        let persisted_err = serde_json::from_value::<RouterPersistedState>(persisted_val)
            .expect_err("RouterPersistedState deve rejeitar campo desconhecido");
        assert!(persisted_err.to_string().contains("unknown field"));

        let mut nested_persisted_val =
            serde_json::to_value(&persisted).expect("serializar RouterPersistedState");
        nested_persisted_val["replay_snapshot"]
            .as_object_mut()
            .expect("objeto replay_snapshot")
            .insert("rogue_snapshot_field".into(), serde_json::json!(true));
        let nested_err = serde_json::from_value::<RouterPersistedState>(nested_persisted_val)
            .expect_err("RouterPersistedState deve rejeitar campo desconhecido em replay_snapshot");
        assert!(nested_err.to_string().contains("unknown field"));
    }

    #[tokio::test]
    async fn commit_verified_with_delta_rollback_and_max_chain_steps_cap() {
        let signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let router = SemanticInferenceRouter::new()
            .with_trusted_afir_keys(vec![signer.public_key().clone()])
            .with_replay_policy_and_clock(ReplayPolicy::new(16, 16, 60, 10), || TEST_TS)
            .with_max_chain_steps(2);
        assert_eq!(router.max_chain_steps(), 2);
        assert_eq!(
            SemanticInferenceRouter::new().max_chain_steps(),
            MAX_PERSISTED_CHAIN_STEPS
        );

        let in0 = arkhe_core::hash_blake3(b"cap-in-0");
        let out0 = arkhe_core::hash_blake3(b"cap-out-0");
        let prep0 = router.prepare_verification(in0, out0);
        let receipt0 = signer
            .issue_receipt(
                "sess-delta",
                1,
                TEST_TS,
                [0x11; 16],
                "bafk2-delta-model",
                in0,
                out0,
                prep0.candidate_root(),
            )
            .expect("recibo 0");
        let verified0 = verify_prepared_async(
            prep0,
            "sess-delta",
            in0,
            out0,
            AttestationProof::Afir(receipt0.clone()),
        )
        .await
        .expect("verificação 0");

        let (env0, delta0) = router
            .commit_verified_delta(0, in0, out0, verified0)
            .expect("commit 0 com delta");
        assert_eq!(router.chain_snapshot(), (env0.inference_root, 1));

        // Rollback por delta deve reverter passo, raiz e nonce AFiR sem erro.
        router.rollback_commit_delta(delta0).expect("rollback 0");
        assert_eq!(router.chain_snapshot(), (Digest32::ZERO, 0));
        assert!(router
            .export_persisted_state()
            .replay_snapshot
            .sessions
            .is_empty());

        // Mesmo recibo/nonce pode ser reenviado após rollback e deve efetivar.
        let env0_retry = router
            .route_inference("sess-delta", in0, out0, AttestationProof::Afir(receipt0))
            .expect("reenvio após rollback deve suceder");
        assert_eq!(env0_retry.inference_root, env0.inference_root);
        assert_eq!(router.chain_snapshot(), (env0.inference_root, 1));

        // Segundo passo atinge exatamente o teto (2).
        let in1 = arkhe_core::hash_blake3(b"cap-in-1");
        let out1 = arkhe_core::hash_blake3(b"cap-out-1");
        let root1 = router.preview_next_root(in1, out1);
        let receipt1 = signer
            .issue_receipt(
                "sess-delta",
                2,
                TEST_TS,
                [0x22; 16],
                "bafk2-delta-model",
                in1,
                out1,
                root1,
            )
            .expect("recibo 1");
        let env1 = router
            .route_inference("sess-delta", in1, out1, AttestationProof::Afir(receipt1))
            .expect("passo 2 no teto deve suceder");
        assert_eq!(router.chain_snapshot(), (env1.inference_root, 2));

        // Terceiro passo excede max_chain_steps e deve falhar fechado sem mutar cadeia nem replay_guard.
        let in2 = arkhe_core::hash_blake3(b"cap-in-2");
        let out2 = arkhe_core::hash_blake3(b"cap-out-2");
        let root2 = router.preview_next_root(in2, out2);
        let receipt2 = signer
            .issue_receipt(
                "sess-delta",
                3,
                TEST_TS,
                [0x33; 16],
                "bafk2-delta-model",
                in2,
                out2,
                root2,
            )
            .expect("recibo 2");
        let err = router
            .route_inference("sess-delta", in2, out2, AttestationProof::Afir(receipt2))
            .expect_err("passo acima do teto deve falhar fechado");
        assert!(matches!(
            err,
            RoutingError::ChainCapacityExceeded { max_steps: 2 }
        ));
        assert_eq!(router.chain_snapshot(), (env1.inference_root, 2));
        assert_eq!(
            router.export_persisted_state().replay_snapshot.sessions["sess-delta"].len(),
            2
        );

        // replace_persisted_state também falha fechado se a cadeia exceder max_chain_steps.
        let exported = router.export_persisted_state();
        let stricter = SemanticInferenceRouter::new().with_max_chain_steps(1);
        let restore_err = stricter
            .replace_persisted_state(exported)
            .expect_err("restauração acima do teto deve falhar fechado");
        assert!(matches!(
            restore_err,
            RoutingError::ChainCapacityExceeded { max_steps: 1 }
        ));
    }

    #[tokio::test]
    async fn cached_root_matches_compute_root_across_append_deserialize_and_rollback() {
        let signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let router = SemanticInferenceRouter::new()
            .with_trusted_afir_keys(vec![signer.public_key().clone()])
            .with_replay_policy_and_clock(ReplayPolicy::new(16, 16, 60, 10), || TEST_TS);

        assert_eq!(router.current_inference_root(), Digest32::ZERO);

        let mut last_delta = None;
        let mut last_receipt = None;
        let mut last_in = Digest32::ZERO;
        let mut last_out = Digest32::ZERO;

        for idx in 0..5u8 {
            let in_d = arkhe_core::hash_blake3(&[b'i', idx]);
            let out_d = arkhe_core::hash_blake3(&[b'o', idx]);
            let prepared = router.prepare_verification(in_d, out_d);
            let candidate_root = prepared.candidate_root();
            let expected_len = prepared.expected_chain_len();
            let receipt = signer
                .issue_receipt(
                    "sess-cached-root",
                    u64::from(idx) + 1,
                    TEST_TS,
                    [idx + 1; 16],
                    "bafk2-blake3-cached-root",
                    in_d,
                    out_d,
                    candidate_root,
                )
                .expect("recibo válido");
            let verified = verify_prepared_async(
                prepared,
                "sess-cached-root",
                in_d,
                out_d,
                AttestationProof::Afir(receipt.clone()),
            )
            .await
            .expect("verificação AFiR");

            let (envelope, delta) = router
                .commit_verified_delta(expected_len, in_d, out_d, verified)
                .expect("commit delta");

            let exported = router.export_persisted_state();
            assert_eq!(router.current_inference_root(), envelope.inference_root);
            assert_eq!(
                router.current_inference_root(),
                exported.chain.compute_root(),
                "current_inference_root (cached_root) deve coincidir com compute_root em N={}",
                idx + 1
            );
            assert_eq!(
                router.chain_snapshot(),
                (exported.chain.compute_root(), usize::from(idx) + 1)
            );

            last_delta = Some(delta);
            last_receipt = Some(receipt);
            last_in = in_d;
            last_out = out_d;
        }

        // Roundtrip serialização/desserialização + restore_persisted_state
        let exported_before_rollback = router.export_persisted_state();
        let encoded = serde_json::to_vec(&exported_before_rollback).expect("serializar estado");
        let decoded: RouterPersistedState =
            serde_json::from_slice(&encoded).expect("desserializar estado");
        let restored = SemanticInferenceRouter::new()
            .with_trusted_afir_keys(vec![signer.public_key().clone()])
            .with_replay_policy_and_clock(ReplayPolicy::new(16, 16, 60, 10), || TEST_TS)
            .restore_persisted_state(decoded)
            .expect("restaurar estado persistido");
        assert_eq!(
            restored.current_inference_root(),
            exported_before_rollback.chain.compute_root()
        );
        assert_eq!(restored.chain_len(), 5);

        // Rollback O(log N) do 5º passo deve restaurar cadeia (N=4) e nonce no AfirReplayGuard
        let delta_to_rollback = last_delta.expect("último delta");
        router
            .rollback_commit_delta(delta_to_rollback.clone())
            .expect("rollback do último delta deve suceder");
        assert_eq!(router.chain_len(), 4);
        let exported_after_rollback = router.export_persisted_state();
        assert_eq!(
            router.current_inference_root(),
            exported_after_rollback.chain.compute_root()
        );
        assert_eq!(
            exported_after_rollback
                .replay_snapshot
                .sessions
                .get("sess-cached-root")
                .map(Vec::len),
            Some(4),
            "nonce revertido não deve permanecer no AfirReplayGuard"
        );

        // Tentar reverter novamente o mesmo delta falha fechado
        assert!(matches!(
            router.rollback_commit_delta(delta_to_rollback),
            Err(RoutingError::RollbackFailed { .. })
        ));

        // Reenviar o 5º recibo revertido deve voltar a suceder e reconstruir a mesma raiz
        let prepared_retry = router.prepare_verification(last_in, last_out);
        let expected_len_retry = prepared_retry.expected_chain_len();
        let verified_retry = verify_prepared_async(
            prepared_retry,
            "sess-cached-root",
            last_in,
            last_out,
            AttestationProof::Afir(last_receipt.expect("último recibo")),
        )
        .await
        .expect("re-verificação após rollback");
        let (re_committed, _) = router
            .commit_verified_delta(expected_len_retry, last_in, last_out, verified_retry)
            .expect("re-commit após rollback deve suceder");
        assert_eq!(
            re_committed.inference_root,
            exported_before_rollback.chain.compute_root()
        );
        assert_eq!(
            router.current_inference_root(),
            exported_before_rollback.chain.compute_root()
        );
    }
}

#![forbid(unsafe_code)]

//! Orquestrador do log canônico `M1-A` (`COMMIT_PROTOCOL.md`, `RECOVERY_PROTOCOL.md`).
//!
//! Camada L4 do DAG fechado de 9 crates.
//! Implementação de domínio: `NOT_IMPLEMENTED` (Fases 2–6).

use m0_root_policy::PolicyRoot;
use m1a_checkpoint::CheckpointRecord;
use m1a_crypto::HashDomain;
use m1a_projection::{DeterministicRattleTypeChecker, PureBeliefProjector};
use m1a_store::AtomicStore;
use m1a_tx::WalTransactionManager;
use m1a_types::{
    EngineState, LeanExportArtifact, M1aError, RattleTerm, RattleTypeError, TrustedAnchorCursor,
    TypeContext,
};
use m1a_validation::{DeterministicLeanLlmAgiBridge, LeanLlmAgiBridge, TransitionProposal};

/// Estado honesto de implementação nas Fases 0–1.
pub const PHASE_STATUS: &str = "NOT_IMPLEMENTED";

/// Domínio criptográfico de encadeamento do log canônico.
pub const LOG_ENTRY_DOMAIN: HashDomain = HashDomain::LogEntry;

/// Contrato de alto nível do motor de log e recuperação integral `1..=N`.
pub trait BeliefLogEngine {
    type Store: AtomicStore;
    type Tx: WalTransactionManager;
    type Projector: PureBeliefProjector;

    fn state(&self) -> EngineState;

    fn recover_integral(&mut self, policy: &PolicyRoot) -> Result<TrustedAnchorCursor, M1aError>;

    fn commit_proposal(
        &mut self,
        policy: &PolicyRoot,
        proposal: TransitionProposal,
    ) -> Result<TrustedAnchorCursor, M1aError>;

    fn latest_checkpoint(&self) -> Result<Option<CheckpointRecord>, M1aError>;
}

/// Executa o fluxo determinístico ponta a ponta do núcleo simbólico M1-A:
/// `RattleTerm` -> `DeterministicRattleTypeChecker` (`m1a-projection`) ->
/// `DeterministicLeanLlmAgiBridge` (`m1a-validation`), preservando `RATTLE / AnTT NOT_RUN`.
pub fn run_deterministic_rattle_pipeline(
    ctx: &TypeContext,
    term: &RattleTerm,
) -> Result<LeanExportArtifact, RattleTypeError> {
    let checker = DeterministicRattleTypeChecker;
    let bridge = DeterministicLeanLlmAgiBridge;
    bridge.export_checked_term(&checker, ctx, term)
}

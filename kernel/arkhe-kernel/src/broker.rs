//! Host-side effect boundary. Agent processes must not possess the executor or
//! its credentials. OS isolation and durable storage are deployment obligations.
use crate::{AuthorizationDecision, ContainmentGate};
use arkhe_core::{
    evidence::EvidenceReader, work::WorkIntent, worker::WorkerExecutionRecord, Digest32,
};
use arkhe_governance::{PolicyBinding, PolicyResolver};
use arkhe_verify_core::action_proof::{self, ActionProof, Trust};
use std::sync::Arc;

pub enum Reservation {
    Acquired,
    Replay(Vec<u8>),
    Uncertain,
}

/// Implementations MUST atomically reserve (caller, operation), comparing the
/// complete binding, persist before dispatch, and never take over uncertain work.
/// An acquired entry remains uncertain after cancellation, panic or storage error.
/// No in-memory implementation is installed as a production default.
pub trait DispatchJournal {
    /// Fail-closed check for a persisted global kill switch. Durable journals MUST
    /// also enforce the kill switch atomically inside their reservation transaction.
    fn check_global_kill_switch(&self) -> Result<(), String> {
        Ok(())
    }
    /// Atomically consumes a caller nonce and reserves dispatch. No fallback to
    /// an old journal that lacks nonce uniqueness is permitted.
    fn reserve_authenticated(
        &mut self,
        _caller: &str,
        _operation: Digest32,
        _binding: Digest32,
        _nonce: Digest32,
    ) -> Result<Reservation, String> {
        Err("journal lacks atomic authenticated nonce consumption".into())
    }
    /// Atomic reservation plus unique closed-mandate consumption across operations,
    /// with optional authenticated caller nonce consumption in the same transaction.
    /// Older journals fail closed until this capability is explicitly implemented.
    fn reserve_payment(
        &mut self,
        _caller: &str,
        _operation: Digest32,
        _binding: Digest32,
        _closed_mandate: Digest32,
        _nonce: Option<Digest32>,
    ) -> Result<Reservation, String> {
        Err("journal lacks atomic closed-mandate consumption".into())
    }
    /// Atomic reservation plus unique closed-mandate AND authenticated-nonce
    /// consumption across operations in a single transaction.
    fn reserve_payment_authenticated(
        &mut self,
        _caller: &str,
        _operation: Digest32,
        _binding: Digest32,
        _closed_mandate: Digest32,
        _nonce: Digest32,
    ) -> Result<Reservation, String> {
        Err(
            "journal lacks atomic combined closed-mandate and authenticated-nonce consumption"
                .into(),
        )
    }
    fn reserve(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
    ) -> Result<Reservation, String>;
    fn complete(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        receipt: &[u8],
    ) -> Result<(), String>;
    /// Finalize an `UNCERTAIN` reservation after an authenticated upstream status
    /// probe confirms completion, advancing the monotonic fencing token.
    fn complete_reconciled(
        &mut self,
        _caller: &str,
        _operation: Digest32,
        _binding: Digest32,
        _expected_fence: u64,
        _receipt: &[u8],
    ) -> Result<(), String> {
        Err("journal lacks fenced reconciliation completion".into())
    }
    /// Escalate an `UNCERTAIN` reservation that could not be resolved by bounded
    /// upstream probes into `manual_reconciliation_requests`.
    fn escalate_manual_reconciliation(
        &mut self,
        _caller: &str,
        _operation: Digest32,
        _binding: Digest32,
        _expected_fence: u64,
        _reason: &str,
    ) -> Result<(), String> {
        Err("journal lacks manual reconciliation escalation".into())
    }
}

/// Result of an idempotent upstream status probe keyed by deterministic operation ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamStatus {
    /// Authenticated upstream status query confirmed the effect completed with this receipt.
    Completed(Vec<u8>),
    /// Upstream outcome remains indeterminate; never blindly retry.
    Indeterminate(String),
}

/// Outcome of a bounded reconciliation pass over an `UNCERTAIN` dispatch slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconciliationOutcome {
    Completed(Vec<u8>),
    EscalatedToManual { reason: String },
}

/// A trusted host implements this against one configured capability. The agent
/// cannot select executable paths, URLs or credentials through a broker parameter.
pub trait CapabilityExecutor {
    fn execute(&mut self, intent: &WorkIntent) -> Result<Vec<u8>, String>;
    /// Migrated capability consumes exactly the authenticated action. Old
    /// executors must explicitly adapt their parameter schema before dispatch.
    fn execute_authenticated(
        &mut self,
        _intent: &WorkIntent,
        _action: &arkhe_verify_core::policy::Action,
    ) -> Result<Vec<u8>, String> {
        Err("executor lacks authenticated parameter adapter".into())
    }
    /// Optional idempotent upstream status probe keyed by deterministic operation ID.
    /// Defaults to `None` (no status probe available; reconciler escalates to manual).
    fn probe_status(
        &mut self,
        _caller: &str,
        _operation_id: Digest32,
        _binding: Digest32,
    ) -> Option<Result<UpstreamStatus, String>> {
        None
    }
    /// Executes an AP2 payment strictly from the gate-verified `PaymentExecution`
    /// fields (`network`, `payee`, `currency`, `amount_minor`, `instrument_digest`)
    /// rather than raw agent parameters. Fails closed by default so executors that
    /// omit a verified payment adapter cannot silently fall back to `execute`.
    fn execute_payment(
        &mut self,
        _intent: &WorkIntent,
        _execution: &arkhe_core::formal_proof::PaymentExecution,
    ) -> Result<Vec<u8>, String> {
        Err("executor lacks verified PaymentExecution adapter".into())
    }
}

/// Async shared-reference counterpart to [`DispatchJournal`] for concurrent HTTP services.
///
/// Implementations MUST atomically reserve `(caller, operation)`, comparing the
/// complete binding, persist before dispatch, and never take over uncertain work.
/// An acquired entry remains uncertain after cancellation, panic, or storage error.
#[async_trait::async_trait]
pub trait AsyncDispatchJournal: Send + Sync {
    /// Fail-closed check for a persisted global kill switch. Durable journals MUST
    /// also enforce the kill switch atomically inside their reservation transaction.
    async fn check_global_kill_switch(&self) -> Result<(), String> {
        Ok(())
    }
    /// Atomically consumes a caller nonce and reserves dispatch. No fallback to
    /// an old journal that lacks nonce uniqueness is permitted.
    async fn reserve_authenticated(
        &self,
        _caller: &str,
        _operation: Digest32,
        _binding: Digest32,
        _nonce: Digest32,
    ) -> Result<Reservation, String> {
        Err("journal lacks atomic authenticated nonce consumption".into())
    }
    /// Atomic reservation plus unique closed-mandate consumption across operations,
    /// with optional authenticated caller nonce consumption in the same transaction.
    /// Older journals fail closed until this capability is explicitly implemented.
    async fn reserve_payment(
        &self,
        _caller: &str,
        _operation: Digest32,
        _binding: Digest32,
        _closed_mandate: Digest32,
        _nonce: Option<Digest32>,
    ) -> Result<Reservation, String> {
        Err("journal lacks atomic closed-mandate consumption".into())
    }
    /// Atomic reservation plus unique closed-mandate AND authenticated-nonce
    /// consumption across operations in a single transaction.
    async fn reserve_payment_authenticated(
        &self,
        _caller: &str,
        _operation: Digest32,
        _binding: Digest32,
        _closed_mandate: Digest32,
        _nonce: Digest32,
    ) -> Result<Reservation, String> {
        Err(
            "journal lacks atomic combined closed-mandate and authenticated-nonce consumption"
                .into(),
        )
    }
    async fn reserve(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
    ) -> Result<Reservation, String>;
    async fn complete(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        receipt: &[u8],
    ) -> Result<(), String>;
    /// Finalize an `UNCERTAIN` reservation after an authenticated upstream status
    /// probe confirms completion, advancing the monotonic fencing token.
    async fn complete_reconciled(
        &self,
        _caller: &str,
        _operation: Digest32,
        _binding: Digest32,
        _expected_fence: u64,
        _receipt: &[u8],
    ) -> Result<(), String> {
        Err("journal lacks fenced reconciliation completion".into())
    }
    /// Escalate an `UNCERTAIN` reservation that could not be resolved by bounded
    /// upstream probes into `manual_reconciliation_requests`.
    async fn escalate_manual_reconciliation(
        &self,
        _caller: &str,
        _operation: Digest32,
        _binding: Digest32,
        _expected_fence: u64,
        _reason: &str,
    ) -> Result<(), String> {
        Err("journal lacks manual reconciliation escalation".into())
    }
}

#[async_trait::async_trait]
impl<J: AsyncDispatchJournal + ?Sized> AsyncDispatchJournal for Arc<J> {
    async fn check_global_kill_switch(&self) -> Result<(), String> {
        (**self).check_global_kill_switch().await
    }

    async fn reserve_authenticated(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        nonce: Digest32,
    ) -> Result<Reservation, String> {
        (**self)
            .reserve_authenticated(caller, operation, binding, nonce)
            .await
    }

    async fn reserve_payment(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        closed_mandate: Digest32,
        nonce: Option<Digest32>,
    ) -> Result<Reservation, String> {
        (**self)
            .reserve_payment(caller, operation, binding, closed_mandate, nonce)
            .await
    }

    async fn reserve_payment_authenticated(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        closed_mandate: Digest32,
        nonce: Digest32,
    ) -> Result<Reservation, String> {
        (**self)
            .reserve_payment_authenticated(caller, operation, binding, closed_mandate, nonce)
            .await
    }

    async fn reserve(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
    ) -> Result<Reservation, String> {
        (**self).reserve(caller, operation, binding).await
    }

    async fn complete(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        receipt: &[u8],
    ) -> Result<(), String> {
        (**self).complete(caller, operation, binding, receipt).await
    }

    async fn complete_reconciled(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        receipt: &[u8],
    ) -> Result<(), String> {
        (**self)
            .complete_reconciled(caller, operation, binding, expected_fence, receipt)
            .await
    }

    async fn escalate_manual_reconciliation(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        reason: &str,
    ) -> Result<(), String> {
        (**self)
            .escalate_manual_reconciliation(caller, operation, binding, expected_fence, reason)
            .await
    }
}

/// Async shared-reference counterpart to [`CapabilityExecutor`] for concurrent dispatch.
/// The agent cannot select executable paths, URLs, or credentials through a broker parameter.
#[async_trait::async_trait]
pub trait AsyncCapabilityExecutor: Send + Sync {
    async fn execute(&self, intent: &WorkIntent) -> Result<Vec<u8>, String>;
    /// Migrated capability consumes exactly the authenticated action. Old
    /// executors must explicitly adapt their parameter schema before dispatch.
    async fn execute_authenticated(
        &self,
        _intent: &WorkIntent,
        _action: &arkhe_verify_core::policy::Action,
    ) -> Result<Vec<u8>, String> {
        Err("executor lacks authenticated parameter adapter".into())
    }
    /// Executes an AP2 payment strictly from the gate-verified `PaymentExecution`
    /// fields (`network`, `payee`, `currency`, `amount_minor`, `instrument_digest`)
    /// rather than raw agent parameters.
    async fn execute_payment(
        &self,
        _intent: &WorkIntent,
        _execution: &arkhe_core::formal_proof::PaymentExecution,
    ) -> Result<Vec<u8>, String> {
        Err("executor lacks verified PaymentExecution adapter".into())
    }
    /// Optional idempotent upstream status probe keyed by deterministic operation ID.
    /// Defaults to `None` (no status probe available; reconciler escalates to manual).
    async fn probe_status(
        &self,
        _caller: &str,
        _operation_id: Digest32,
        _binding: Digest32,
    ) -> Option<Result<UpstreamStatus, String>> {
        None
    }
}

#[async_trait::async_trait]

/// Async shared-reference counterpart to [`DispatchJournal`] for concurrent HTTP services.
///
/// Implementations MUST atomically reserve `(caller, operation)`, comparing the
/// complete binding, persist before dispatch, and never take over uncertain work.
/// An acquired entry remains uncertain after cancellation, panic, or storage error.
#[async_trait::async_trait]
pub trait AsyncDispatchJournal: Send + Sync {
    /// Fail-closed check for a persisted global kill switch. Durable journals MUST
    /// also enforce the kill switch atomically inside their reservation transaction.
    async fn check_global_kill_switch(&self) -> Result<(), String> {
        Ok(())
    }
    /// Atomically consumes a caller nonce and reserves dispatch. No fallback to
    /// an old journal that lacks nonce uniqueness is permitted.
    async fn reserve_authenticated(
        &self,
        _caller: &str,
        _operation: Digest32,
        _binding: Digest32,
        _nonce: Digest32,
    ) -> Result<Reservation, String> {
        Err("journal lacks atomic authenticated nonce consumption".into())
    }
    /// Atomic reservation plus unique closed-mandate consumption across operations,
    /// with optional authenticated caller nonce consumption in the same transaction.
    /// Older journals fail closed until this capability is explicitly implemented.
    async fn reserve_payment(
        &self,
        _caller: &str,
        _operation: Digest32,
        _binding: Digest32,
        _closed_mandate: Digest32,
        _nonce: Option<Digest32>,
    ) -> Result<Reservation, String> {
        Err("journal lacks atomic closed-mandate consumption".into())
    }
    /// Atomic reservation plus unique closed-mandate AND authenticated-nonce
    /// consumption across operations in a single transaction.
    async fn reserve_payment_authenticated(
        &self,
        _caller: &str,
        _operation: Digest32,
        _binding: Digest32,
        _closed_mandate: Digest32,
        _nonce: Digest32,
    ) -> Result<Reservation, String> {
        Err(
            "journal lacks atomic combined closed-mandate and authenticated-nonce consumption"
                .into(),
        )
    }
    async fn reserve(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
    ) -> Result<Reservation, String>;
    async fn complete(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        receipt: &[u8],
    ) -> Result<(), String>;
    /// Finalize an `UNCERTAIN` reservation after an authenticated upstream status
    /// probe confirms completion, advancing the monotonic fencing token.
    async fn complete_reconciled(
        &self,
        _caller: &str,
        _operation: Digest32,
        _binding: Digest32,
        _expected_fence: u64,
        _receipt: &[u8],
    ) -> Result<(), String> {
        Err("journal lacks fenced reconciliation completion".into())
    }
    /// Escalate an `UNCERTAIN` reservation that could not be resolved by bounded
    /// upstream probes into `manual_reconciliation_requests`.
    async fn escalate_manual_reconciliation(
        &self,
        _caller: &str,
        _operation: Digest32,
        _binding: Digest32,
        _expected_fence: u64,
        _reason: &str,
    ) -> Result<(), String> {
        Err("journal lacks manual reconciliation escalation".into())
    }
}

#[async_trait::async_trait]
impl<J: AsyncDispatchJournal + ?Sized> AsyncDispatchJournal for Arc<J> {
    async fn check_global_kill_switch(&self) -> Result<(), String> {
        (**self).check_global_kill_switch().await
    }

    async fn reserve_authenticated(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        nonce: Digest32,
    ) -> Result<Reservation, String> {
        (**self)
            .reserve_authenticated(caller, operation, binding, nonce)
            .await
    }

    async fn reserve_payment(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        closed_mandate: Digest32,
        nonce: Option<Digest32>,
    ) -> Result<Reservation, String> {
        (**self)
            .reserve_payment(caller, operation, binding, closed_mandate, nonce)
            .await
    }

    async fn reserve_payment_authenticated(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        closed_mandate: Digest32,
        nonce: Digest32,
    ) -> Result<Reservation, String> {
        (**self)
            .reserve_payment_authenticated(caller, operation, binding, closed_mandate, nonce)
            .await
    }

    async fn reserve(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
    ) -> Result<Reservation, String> {
        (**self).reserve(caller, operation, binding).await
    }

    async fn complete(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        receipt: &[u8],
    ) -> Result<(), String> {
        (**self).complete(caller, operation, binding, receipt).await
    }

    async fn complete_reconciled(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        receipt: &[u8],
    ) -> Result<(), String> {
        (**self)
            .complete_reconciled(caller, operation, binding, expected_fence, receipt)
            .await
    }

    async fn escalate_manual_reconciliation(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        reason: &str,
    ) -> Result<(), String> {
        (**self)
            .escalate_manual_reconciliation(caller, operation, binding, expected_fence, reason)
            .await
    }
}

/// Async shared-reference counterpart to [`CapabilityExecutor`] for concurrent dispatch.
/// The agent cannot select executable paths, URLs, or credentials through a broker parameter.
#[async_trait::async_trait]
pub trait AsyncCapabilityExecutor: Send + Sync {
    async fn execute(&self, intent: &WorkIntent) -> Result<Vec<u8>, String>;
    /// Migrated capability consumes exactly the authenticated action. Old
    /// executors must explicitly adapt their parameter schema before dispatch.
    async fn execute_authenticated(
        &self,
        _intent: &WorkIntent,
        _action: &arkhe_verify_core::policy::Action,
    ) -> Result<Vec<u8>, String> {
        Err("executor lacks authenticated parameter adapter".into())
    }
    /// Executes an AP2 payment strictly from the gate-verified `PaymentExecution`
    /// fields (`network`, `payee`, `currency`, `amount_minor`, `instrument_digest`)
    /// rather than raw agent parameters.
    async fn execute_payment(
        &self,
        intent: &WorkIntent,
        _execution: &arkhe_core::formal_proof::PaymentExecution,
    ) -> Result<Vec<u8>, String> {
        self.execute(intent).await
    }
    /// Optional idempotent upstream status probe keyed by deterministic operation ID.
    /// Defaults to `None` (no status probe available; reconciler escalates to manual).
    async fn probe_status(
        &self,
        _caller: &str,
        _operation_id: Digest32,
        _binding: Digest32,
    ) -> Option<Result<UpstreamStatus, String>> {
        None
    }
}

#[async_trait::async_trait]
impl<X: AsyncCapabilityExecutor + ?Sized> AsyncCapabilityExecutor for Arc<X> {
    async fn execute(&self, intent: &WorkIntent) -> Result<Vec<u8>, String> {
        (**self).execute(intent).await
    }

    async fn execute_authenticated(
        &self,
        intent: &WorkIntent,
        action: &arkhe_verify_core::policy::Action,
    ) -> Result<Vec<u8>, String> {
        (**self).execute_authenticated(intent, action).await
    }

    async fn execute_payment(
        &self,
        intent: &WorkIntent,
        execution: &arkhe_core::formal_proof::PaymentExecution,
    ) -> Result<Vec<u8>, String> {
        (**self).execute_payment(intent, execution).await
    }

    async fn probe_status(
        &self,
        caller: &str,
        operation_id: Digest32,
        binding: Digest32,
    ) -> Option<Result<UpstreamStatus, String>> {
        (**self).probe_status(caller, operation_id, binding).await
    }
}

#[cfg(feature = "sqlite-broker")]
impl<R: PolicyResolver, X: CapabilityExecutor>
    CapabilityBroker<R, crate::broker_sqlite::SqliteDispatchJournal, X>
{
    pub fn global_kill_switch_state(
        &self,
    ) -> Result<crate::broker_sqlite::GlobalKillSwitchState, String> {
        self.journal.global_kill_switch_state()
    }

    pub fn engage_global_kill_switch_as(
        &mut self,
        operator: &crate::broker_sqlite::AuthenticatedOperator,
        reason: &str,
        now_ns: i64,
    ) -> Result<crate::broker_sqlite::GlobalKillSwitchState, String> {
        self.journal
            .engage_global_kill_switch_as(operator, reason, now_ns)
    }

    pub fn disengage_global_kill_switch_as(
        &mut self,
        operator: &crate::broker_sqlite::AuthenticatedOperator,
        reason: &str,
        now_ns: i64,
    ) -> Result<crate::broker_sqlite::GlobalKillSwitchState, String> {
        self.journal
            .disengage_global_kill_switch_as(operator, reason, now_ns)
    }

    pub fn engage_global_kill_switch(
        &mut self,
        operator: &str,
        reason: &str,
        now_ns: i64,
    ) -> Result<crate::broker_sqlite::GlobalKillSwitchState, String> {
        self.journal
            .engage_global_kill_switch(operator, reason, now_ns)
    }

    pub fn disengage_global_kill_switch(
        &mut self,
        operator: &str,
        reason: &str,
        now_ns: i64,
    ) -> Result<crate::broker_sqlite::GlobalKillSwitchState, String> {
        self.journal
            .disengage_global_kill_switch(operator, reason, now_ns)
    }

    pub fn kill_switch_audit_log(
        &self,
    ) -> Result<Vec<crate::broker_sqlite::KillSwitchAuditEntry>, String> {
        self.journal.kill_switch_audit_log()
    }

    pub fn check_global_kill_switch(&self) -> Result<(), String> {
        self.journal.check_global_kill_switch()
    }

    pub fn list_uncertain(&self) -> Result<Vec<crate::broker_sqlite::UncertainDispatch>, String> {
        self.journal.list_uncertain()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn reconcile_uncertain_verdict(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        verdict: crate::broker_sqlite::ReconciliationVerdictKind,
        operator: &crate::broker_sqlite::AuthenticatedOperator,
        resolution_digest: Digest32,
        resolution_json: &str,
        receipt_bytes: &[u8],
        reconciled_at: i64,
    ) -> Result<crate::broker_sqlite::ReconciledDispatch, String> {
        self.journal.reconcile_uncertain(
            caller,
            operation,
            binding,
            verdict,
            operator,
            resolution_digest,
            resolution_json,
            receipt_bytes,
            reconciled_at,
        )
    }

    /// Reserve a dispatch slot in the durable SQLite WAL journal before invoking an external effect.
    pub fn reserve_dispatch(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
    ) -> Result<Reservation, String> {
        self.journal.reserve(caller, operation, binding)
    }

    /// Mark an owned `UNCERTAIN` dispatch slot as `COMPLETED` after external execution succeeds.
    pub fn complete_dispatch(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        receipt: &[u8],
    ) -> Result<(), String> {
        self.journal.complete(caller, operation, binding, receipt)
    }

    /// Execute an intent through the host-configured allowlisted `CapabilityExecutor`.
    pub fn execute_via_executor(&mut self, intent: &WorkIntent) -> Result<Vec<u8>, String> {
        self.executor.execute(intent)
    }

    /// Local SQLite effects only. External effects must use reserve-before-send
    /// and preserve uncertainty, or an actual provider idempotency contract.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_authenticated_local<E: EvidenceReader, F>(
        &mut self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        proof: &ActionProof,
        trust: &Trust,
        effect: F,
    ) -> Result<crate::broker_sqlite::TransactionalResult, String>
    where
        F: FnOnce(
            &rusqlite::Transaction<'_>,
            &arkhe_verify_core::policy::Action,
        ) -> Result<Vec<u8>, String>,
    {
        self.journal.check_global_kill_switch()?;
        if self
            .gate
            .resolver
            .required_formal_predicate(intent, policy)
            .is_some()
            || policy.policy_digest != trust.policy_digest
        {
            return Err("local transaction profile/mandate mismatch".into());
        }
        let request = self
            .gate
            .authenticated_request(intent, worker, policy, evidence)
            .await?
            .ok_or("local transaction requires authenticated policy")?;
        let mandate = action_proof::verify(proof, intent, trust).map_err(str::to_owned)?;
        if let AuthorizationDecision::Reject { reason } = self
            .gate
            .authorize_admitted(intent, worker, policy, evidence)
            .await
        {
            return Err(reason);
        }
        let mut bytes = intent.parameters_digest.0.to_vec();
        bytes.extend_from_slice(&mandate.0);
        bytes.extend_from_slice(&policy.policy_digest.0);
        bytes.extend_from_slice(&request.signed_intent.intent.policy_digest);
        let binding = Digest32::blake3(b"AKG:BROKER:DISPATCH:v1\0", &bytes);
        let mut nonce = intent.requested_by.as_bytes().to_vec();
        nonce.extend_from_slice(&intent.request_identity.0 .0);
        let nonce = Digest32::blake3(b"AKG:BROKER:AUTH-NONCE:v1\0", &nonce);
        self.journal.transact_authenticated(
            &intent.requested_by,
            intent.operation_id(),
            binding,
            nonce,
            |tx| effect(tx, &request.action),
        )
    }
}

pub struct CapabilityBroker<R: PolicyResolver, J: DispatchJournal, X: CapabilityExecutor> {
    gate: ContainmentGate<R>,
    journal: J,
    executor: X,
}
impl<R: PolicyResolver, J: DispatchJournal, X: CapabilityExecutor> CapabilityBroker<R, J, X> {
    pub fn new(gate: ContainmentGate<R>, journal: J, executor: X) -> Self {
        Self {
            gate,
            journal,
            executor,
        }
    }
    /// AP2-validated path. The required Payment predicate is checked by the
    /// gate; no local mandate is substituted for AP2 protocol validation.
    /// When an authenticated profile is active, closed-mandate and caller-nonce
    /// consumption are enforced atomically in a single journal transaction.
    pub async fn execute_payment<E: EvidenceReader>(
        &mut self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
    ) -> Result<Vec<u8>, String> {
        self.journal.check_global_kill_switch()?;
        if !matches!(
            self.gate.resolver.required_formal_predicate(intent, policy),
            Some(arkhe_core::formal_proof::FormalPredicate::PaymentMandate(_))
        ) {
            return Err("payment capability requires AP2 formal predicate".into());
        }
        let authenticated = self
            .gate
            .authenticated_request(intent, worker, policy, evidence)
            .await?;
        // The same credential may have multiple SD-JWT presentations. Never use
        // raw presentation bytes as its single-use identity. A later gate read
        // must authenticate the SAME role digest bound by this worker record.
        let (consumption, execution) = match evidence.formal_proof(worker.digest()).await? {
            Some(arkhe_core::formal_proof::ProofCarryingOutput::PaymentMandate(proof))
                if proof.role.digest() == worker.input_digest =>
            {
                (proof.role.closed_mandate_id, proof.role.execution)
            }
            _ => return Err("payment consumption identity unavailable or unbound".into()),
        };
        match self
            .gate
            .authorize_admitted(intent, worker, policy, evidence)
            .await
        {
            AuthorizationDecision::Allow { .. } => {}
            AuthorizationDecision::Reject { reason } => return Err(reason),
        }
        let mut bytes = intent.parameters_digest.0.to_vec();
        bytes.extend_from_slice(&intent.target.0);
        bytes.extend_from_slice(&policy.policy_digest.0);
        if let Some(request) = &authenticated {
            bytes.extend_from_slice(&request.signed_intent.intent.policy_digest);
        }
        let binding = Digest32::blake3(b"AKG:BROKER:AP2:DISPATCH:v1\0", &bytes);
        let nonce = authenticated.as_ref().map(|_| {
            let mut n = intent.requested_by.as_bytes().to_vec();
            n.extend_from_slice(&intent.request_identity.0 .0);
            Digest32::blake3(b"AKG:BROKER:AUTH-NONCE:v1\0", &n)
        });
        let id = intent.operation_id();
        match self
            .journal
            .reserve_payment(&intent.requested_by, id, binding, consumption, nonce)?
        {
            Reservation::Replay(receipt) => return Ok(receipt),
            Reservation::Uncertain => {
                return Err("manual reconciliation required; payment not repeated".into())
            }
            Reservation::Acquired => {}
        }
        let receipt = self.executor.execute_payment(intent, &execution)?;
        self.journal
            .complete(&intent.requested_by, id, binding, &receipt)?;
        Ok(receipt)
    }
    #[allow(clippy::too_many_arguments)]
    pub async fn execute<E: EvidenceReader>(
        &mut self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        proof: &ActionProof,
        trust: &Trust,
    ) -> Result<Vec<u8>, String> {
        self.journal.check_global_kill_switch()?;
        if matches!(
            self.gate.resolver.required_formal_predicate(intent, policy),
            Some(arkhe_core::formal_proof::FormalPredicate::PaymentMandate(_))
        ) {
            return Err("payment predicates require atomic closed-mandate consumption path".into());
        }
        if policy.policy_digest != trust.policy_digest {
            return Err("broker policy does not match mandate trust".into());
        }
        let mandate = action_proof::verify(proof, intent, trust).map_err(str::to_owned)?;
        let authenticated = self
            .gate
            .authenticated_request(intent, worker, policy, evidence)
            .await?;
        let authorization = match self
            .gate
            .authorize_admitted(intent, worker, policy, evidence)
            .await
        {
            AuthorizationDecision::Allow { authorization_ref } => authorization_ref,
            AuthorizationDecision::Reject { reason } => return Err(reason),
        };
        // Context/worker evidence may be refreshed on a retry. The immutable
        // dispatch binding instead fixes principal, parameters, mandate and policy.
        let mut bytes = intent.parameters_digest.0.to_vec();
        bytes.extend_from_slice(&mandate.0);
        bytes.extend_from_slice(&policy.policy_digest.0);
        if let Some(request) = &authenticated {
            bytes.extend_from_slice(&request.signed_intent.intent.policy_digest);
        }
        let binding = Digest32::blake3(b"AKG:BROKER:DISPATCH:v1\0", &bytes);
        let _checked_authorization = authorization;
        let id = intent.operation_id();
        let reservation = if authenticated.is_some() {
            // Consumption is global across targets/types for the same caller's
            // request nonce; changing the operation ID cannot reuse that nonce.
            let mut nonce = intent.requested_by.as_bytes().to_vec();
            nonce.extend_from_slice(&intent.request_identity.0 .0);
            let nonce = Digest32::blake3(b"AKG:BROKER:AUTH-NONCE:v1\0", &nonce);
            self.journal
                .reserve_authenticated(&intent.requested_by, id, binding, nonce)?
        } else {
            self.journal.reserve(&intent.requested_by, id, binding)?
        };
        match reservation {
            Reservation::Replay(receipt) => return Ok(receipt),
            Reservation::Uncertain => {
                return Err("manual reconciliation required; dispatch not repeated".into())
            }
            Reservation::Acquired => {}
        }
        // Failure and cancellation intentionally leave the reservation uncertain.
        let receipt = match &authenticated {
            Some(request) => self
                .executor
                .execute_authenticated(intent, &request.action)?,
            None => self.executor.execute(intent)?,
        };
        self.journal
            .complete(&intent.requested_by, id, binding, &receipt)?;
        Ok(receipt)
    }

    pub fn journal(&self) -> &J {
        &self.journal
    }

    pub fn journal_mut(&mut self) -> &mut J {
        &mut self.journal
    }

    /// Bounded reconciliation for an `UNCERTAIN` dispatch slot.
    ///
    /// Never retries `executor.execute(...)` blindly. Only transitions
    /// `UNCERTAIN -> COMPLETED` when an authenticated upstream status probe
    /// confirms completion with a receipt; otherwise escalates to
    /// `manual_reconciliation_requests` after at most `max_probes` attempts.
    pub fn reconcile_uncertain(
        &mut self,
        caller: &str,
        operation_id: Digest32,
        binding: Digest32,
        expected_fence: u64,
        max_probes: usize,
    ) -> Result<ReconciliationOutcome, String> {
        let attempts = max_probes.max(1);
        let mut last_reason = "upstream status indeterminate".to_string();
        for _ in 0..attempts {
            match self.executor.probe_status(caller, operation_id, binding) {
                None => {
                    let reason = "executor lacks idempotent status probe".to_string();
                    self.journal.escalate_manual_reconciliation(
                        caller,
                        operation_id,
                        binding,
                        expected_fence,
                        &reason,
                    )?;
                    return Ok(ReconciliationOutcome::EscalatedToManual { reason });
                }
                Some(Ok(UpstreamStatus::Completed(receipt))) => {
                    self.journal.complete_reconciled(
                        caller,
                        operation_id,
                        binding,
                        expected_fence,
                        &receipt,
                    )?;
                    return Ok(ReconciliationOutcome::Completed(receipt));
                }
                Some(Ok(UpstreamStatus::Indeterminate(reason))) => {
                    if !reason.trim().is_empty() {
                        last_reason = reason;
                    }
                }
                Some(Err(err)) => {
                    if !err.trim().is_empty() {
                        last_reason = format!("upstream probe error: {err}");
                    }
                }
            }
        }
        self.journal.escalate_manual_reconciliation(
            caller,
            operation_id,
            binding,
            expected_fence,
            &last_reason,
        )?;
        Ok(ReconciliationOutcome::EscalatedToManual {
            reason: last_reason,
        })
    }
}

fn ap2_dispatch_binding(
    intent: &WorkIntent,
    policy: &PolicyBinding,
    authenticated: Option<&arkhe_verify_core::policy::Request>,
) -> Digest32 {
    let mut bytes = intent.parameters_digest.0.to_vec();
    bytes.extend_from_slice(&intent.target.0);
    bytes.extend_from_slice(&policy.policy_digest.0);
    if let Some(request) = authenticated {
        bytes.extend_from_slice(&request.signed_intent.intent.policy_digest);
    }
    Digest32::blake3(b"AKG:BROKER:AP2:DISPATCH:v1\0", &bytes)
}

fn dispatch_binding(
    intent: &WorkIntent,
    mandate: Digest32,
    policy: &PolicyBinding,
    authenticated: Option<&arkhe_verify_core::policy::Request>,
) -> Digest32 {
    let mut bytes = intent.parameters_digest.0.to_vec();
    bytes.extend_from_slice(&mandate.0);
    bytes.extend_from_slice(&policy.policy_digest.0);
    if let Some(request) = authenticated {
        bytes.extend_from_slice(&request.signed_intent.intent.policy_digest);
    }
    Digest32::blake3(b"AKG:BROKER:DISPATCH:v1\0", &bytes)
}

fn auth_nonce(intent: &WorkIntent) -> Digest32 {
    let mut n = intent.requested_by.as_bytes().to_vec();
    n.extend_from_slice(&intent.request_identity.0 .0);
    Digest32::blake3(b"AKG:BROKER:AUTH-NONCE:v1\0", &n)
}

/// Concurrent async counterpart to [`CapabilityBroker`] using shared `&self`
/// references across gate verification, durable journal transactions, and
/// host-side capability execution.
pub struct AsyncCapabilityBroker<
    R: PolicyResolver,
    J: AsyncDispatchJournal,
    X: AsyncCapabilityExecutor,
> {
    gate: ContainmentGate<R>,
    journal: J,
    executor: X,
}

impl<R: PolicyResolver, J: AsyncDispatchJournal, X: AsyncCapabilityExecutor>
    AsyncCapabilityBroker<R, J, X>
{
    pub fn new(gate: ContainmentGate<R>, journal: J, executor: X) -> Self {
        Self {
            gate,
            journal,
            executor,
        }
    }

    pub fn journal(&self) -> &J {
        &self.journal
    }

    /// AP2-validated async path. The required Payment predicate is checked by the
    /// gate; no local mandate is substituted for AP2 protocol validation.
    /// When an authenticated profile is active, closed-mandate and caller-nonce
    /// consumption are enforced atomically in a single journal transaction.
    pub async fn execute_payment<E: EvidenceReader>(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
    ) -> Result<Vec<u8>, String> {
        self.journal.check_global_kill_switch().await?;
        if !matches!(
            self.gate.resolver.required_formal_predicate(intent, policy),
            Some(arkhe_core::formal_proof::FormalPredicate::PaymentMandate(_))
        ) {
            return Err("payment capability requires AP2 formal predicate".into());
        }
        let authenticated = self
            .gate
            .authenticated_request(intent, worker, policy, evidence)
            .await?;
        // The same credential may have multiple SD-JWT presentations. Never use
        // raw presentation bytes as its single-use identity. A later gate read
        // must authenticate the SAME role digest bound by this worker record.
        let (consumption, execution) = match evidence.formal_proof(worker.digest()).await? {
            Some(arkhe_core::formal_proof::ProofCarryingOutput::PaymentMandate(proof))
                if proof.role.digest() == worker.input_digest =>
            {
                (proof.role.closed_mandate_id, proof.role.execution)
            }
            _ => return Err("payment consumption identity unavailable or unbound".into()),
        };
        match self
            .gate
            .authorize_admitted(intent, worker, policy, evidence)
            .await
        {
            AuthorizationDecision::Allow { .. } => {}
            AuthorizationDecision::Reject { reason } => return Err(reason),
        }
        let binding = ap2_dispatch_binding(intent, policy, authenticated.as_ref());
        let nonce = authenticated.as_ref().map(|_| auth_nonce(intent));
        let id = intent.operation_id();
        match self
            .journal
            .reserve_payment(&intent.requested_by, id, binding, consumption, nonce)
            .await?
        {
            Reservation::Replay(receipt) => return Ok(receipt),
            Reservation::Uncertain => {
                return Err("manual reconciliation required; payment not repeated".into())
            }
            Reservation::Acquired => {}
        }
        // Failure and cancellation intentionally leave the reservation uncertain.
        let receipt = self.executor.execute_payment(intent, &execution).await?;
        self.journal
            .complete(&intent.requested_by, id, binding, &receipt)
            .await?;
        Ok(receipt)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn execute<E: EvidenceReader>(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        proof: &ActionProof,
        trust: &Trust,
    ) -> Result<Vec<u8>, String> {
        self.journal.check_global_kill_switch().await?;
        if matches!(
            self.gate.resolver.required_formal_predicate(intent, policy),
            Some(arkhe_core::formal_proof::FormalPredicate::PaymentMandate(_))
        ) {
            return Err("payment predicates require atomic closed-mandate consumption path".into());
        }
        if policy.policy_digest != trust.policy_digest {
            return Err("broker policy does not match mandate trust".into());
        }
        let mandate = action_proof::verify(proof, intent, trust).map_err(str::to_owned)?;
        let authenticated = self
            .gate
            .authenticated_request(intent, worker, policy, evidence)
            .await?;
        let authorization = match self
            .gate
            .authorize_admitted(intent, worker, policy, evidence)
            .await
        {
            AuthorizationDecision::Allow { authorization_ref } => authorization_ref,
            AuthorizationDecision::Reject { reason } => return Err(reason),
        };
        let binding = dispatch_binding(intent, mandate, policy, authenticated.as_ref());
        let _checked_authorization = authorization;
        let id = intent.operation_id();
        let reservation = if authenticated.is_some() {
            let nonce = auth_nonce(intent);
            self.journal
                .reserve_authenticated(&intent.requested_by, id, binding, nonce)
                .await?
        } else {
            self.journal
                .reserve(&intent.requested_by, id, binding)
                .await?
        };
        match reservation {
            Reservation::Replay(receipt) => return Ok(receipt),
            Reservation::Uncertain => {
                return Err("manual reconciliation required; dispatch not repeated".into())
            }
            Reservation::Acquired => {}
        }
        // Failure and cancellation intentionally leave the reservation uncertain.
        let receipt = match &authenticated {
            Some(request) => {
                self.executor
                    .execute_authenticated(intent, &request.action)
                    .await?
            }
            None => self.executor.execute(intent).await?,
        };
        self.journal
            .complete(&intent.requested_by, id, binding, &receipt)
            .await?;
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_core::{
        formal_proof::PaymentExecution,
        work::{RequestIdentity, WorkIntent, WorkIntentType},
        Digest32,
    };

    struct ExecuteOnlyExecutor;

    impl CapabilityExecutor for ExecuteOnlyExecutor {
        fn execute(&mut self, _intent: &WorkIntent) -> Result<Vec<u8>, String> {
            Ok(b"raw-execute-should-never-run-for-payment".to_vec())
        }
    }

    #[test]
    fn default_execute_payment_fails_closed_without_calling_execute() {
        let mut exec = ExecuteOnlyExecutor;
        let intent = WorkIntent {
            intent_type: WorkIntentType::ApproveExpense,
            requested_by: "agent-test".into(),
            request_identity: RequestIdentity::new(b"req-default-pay"),
            target: Digest32([1; 32]),
            parameters_digest: Digest32([2; 32]),
            context: vec![],
            context_refs: vec![],
            claimed_created_at: 0,
        };
        let execution = PaymentExecution {
            network: "pix".into(),
            payee: "merchant-1".into(),
            currency: "BRL".into(),
            amount_minor: 1000,
            instrument_digest: Digest32([3; 32]),
            checkout_sha256: [4; 32],
        };
        let err = exec
            .execute_payment(&intent, &execution)
            .expect_err("default execute_payment must fail closed");
        assert_eq!(err, "executor lacks verified PaymentExecution adapter");
    }
}

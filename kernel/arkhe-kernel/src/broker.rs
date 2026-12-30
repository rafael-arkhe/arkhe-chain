//! Host-side effect boundary. Agent processes must not possess the executor or
//! its credentials. OS isolation and durable storage are deployment obligations.
use crate::{
    intent_action_name,
    scope_enforcement::{
        verify_consumer_scope_outcome, ConsumerScopeVerdict, DelegationGrant,
        DeterministicScopeEnforcer, RevocationStatusList, ScopeDispatchContext, ScopeEnforcer,
        ScopeError, ScopeEvaluationRequest, ScopePolicy, SptTxnReceipt,
    },
    AuthorizationDecision, ContainmentGate,
};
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
        // Ordem canônica: safety -> token -> execution.
        if let Err(AuthorizationDecision::Reject { reason }) =
            self.gate.check_safety_pre_dispatch(intent).await
        {
            return Err(reason);
        }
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
            .authorize_broker_admitted(intent, worker, policy, evidence)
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

/// Resultado de um despacho protegido por **P9 Scope Enforcement** contendo tanto
/// o recibo do executor quanto o recibo canônico `SPT-Txn` (RFC 8785 JCS + SHA-256).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedDispatchResult {
    pub execution_receipt: Vec<u8>,
    pub spt_txn_receipt: SptTxnReceipt,
}

pub struct CapabilityBroker<R: PolicyResolver, J: DispatchJournal, X: CapabilityExecutor> {
    gate: ContainmentGate<R>,
    journal: J,
    executor: X,
    agi_metrics: Option<crate::agi_gate::AgiAuthorizationMetrics>,
    constitutional_attestation: Option<crate::SignedConstitutionalAttestation>,
    authorized_bindings: std::collections::BTreeSet<(String, Digest32, Digest32)>,
    warden: Option<Arc<dyn crate::warden::WardenCheckAddress>>,
    scope_policy: Option<ScopePolicy>,
    scope_enforcer: Option<Arc<dyn ScopeEnforcer>>,
    revocation_status_list: Option<Arc<dyn RevocationStatusList>>,
    spt_txn_receipts: Vec<SptTxnReceipt>,
}
impl<R: PolicyResolver, J: DispatchJournal, X: CapabilityExecutor> CapabilityBroker<R, J, X> {
    pub fn new(gate: ContainmentGate<R>, journal: J, executor: X) -> Self {
        Self {
            gate,
            journal,
            executor,
            agi_metrics: None,
            constitutional_attestation: None,
            authorized_bindings: std::collections::BTreeSet::new(),
            warden: None,
            scope_policy: None,
            scope_enforcer: None,
            revocation_status_list: None,
            spt_txn_receipts: Vec::new(),
        }
    }

    pub fn with_warden(mut self, warden: Arc<dyn crate::warden::WardenCheckAddress>) -> Self {
        self.warden = Some(warden);
        self
    }

    /// Acopla a [`RevocationStatusList`] *fail-closed* verificada no ponto exato de
    /// consumo/dispatch (`R-I35`).
    pub fn with_revocation_status_list(
        mut self,
        status_list: Arc<dyn RevocationStatusList>,
    ) -> Self {
        self.revocation_status_list = Some(status_list);
        self
    }

    /// Despacha uma ferramenta exigindo TTL monotônico de delegação (`R-I34`) e
    /// verificação *fail-closed* da `status-list` de revogação no exato ponto de
    /// consumo/dispatch (`R-I35`), antes da execução da ferramenta.
    pub fn dispatch_tool_with_delegation_grant(
        &mut self,
        intent: &WorkIntent,
        grant: &DelegationGrant,
        now_secs: u64,
    ) -> Result<Vec<u8>, ScopeError> {
        // R-I34: enforçamento fail-closed de TTL monotônico e validade temporal.
        grant.validate_at(now_secs)?;

        // R-I35: consulta obrigatória à status-list no ponto exato de consumo/dispatch.
        let status_list = self.revocation_status_list.as_ref().ok_or_else(|| {
            ScopeError::StatusListUnavailable {
                reason: "status-list de revogação não configurada no CapabilityBroker".to_string(),
            }
        })?;
        if status_list.is_revoked(&grant.grant_id, now_secs)? {
            return Err(ScopeError::GrantRevoked {
                grant_id: grant.grant_id.clone(),
            });
        }

        // Defesa em profundidade: se o Warden W3 também estiver acoplado, exige check_address + CallToken.
        if let Some(warden) = &self.warden {
            let address = format!("tool:{}", crate::intent_action_name(&intent.intent_type));
            let op_hex = intent.operation_id().to_hex();
            let token = warden
                .check_address(&address, &grant.grant_id, &op_hex, now_secs)
                .map_err(|err| ScopeError::DispatchExecutionFailed {
                    reason: err.to_string(),
                })?;
            warden
                .verify_call_token(Some(&token), &address, &op_hex, now_secs)
                .map_err(|err| ScopeError::DispatchExecutionFailed {
                    reason: err.to_string(),
                })?;
        }

        self.executor
            .execute(intent)
            .map_err(|reason| ScopeError::DispatchExecutionFailed { reason })
    }

    /// Executa consulta pré-tool obrigatória (`R-I26`) via Warden W3 antes de despachar
    /// a ferramenta no executor, emitindo e validando `CallToken` de vida curta (`R-I27`),
    /// e exigindo verificação *fail-closed* da `status-list` de revogação (`R-I35`) no ponto
    /// exato de dispatch. Falha fechado com [`crate::warden::WardenError::StatusListUnavailable`]
    /// se `revocation_status_list` não estiver configurada, estiver indisponível ou stale.
    pub fn dispatch_tool_with_warden(
        &mut self,
        intent: &WorkIntent,
        tool_address: &str,
        grant_id: &str,
        now_secs: u64,
    ) -> Result<(crate::warden::CallToken, Vec<u8>), crate::warden::WardenError> {
        let warden = self.warden.as_ref().ok_or_else(|| {
            crate::warden::WardenError::MissingCheckAddress {
                address: tool_address.to_string(),
            }
        })?;
        let op_hex = intent.operation_id().to_hex();
        let token = warden.check_address(tool_address, grant_id, &op_hex, now_secs)?;
        warden.verify_call_token(Some(&token), tool_address, &op_hex, now_secs)?;
        // R-I35: verificação obrigatória fail-closed da status-list imediatamente antes da execução da tool.
        let status_list = self.revocation_status_list.as_ref().ok_or_else(|| {
            crate::warden::WardenError::StatusListUnavailable {
                reason: "status-list de revogação não configurada no CapabilityBroker".to_string(),
            }
        })?;
        match status_list.is_revoked(grant_id, now_secs) {
            Ok(true) => {
                return Err(crate::warden::WardenError::GrantPermanentlyRevoked {
                    grant_id: grant_id.to_string(),
                });
            }
            Ok(false) => {}
            Err(err) => {
                return Err(crate::warden::WardenError::StatusListUnavailable {
                    reason: err.to_string(),
                });
            }
        }
        let receipt = self
            .executor
            .execute(intent)
            .map_err(|reason| crate::warden::WardenError::DispatchExecutionFailed { reason })?;
        Ok((token, receipt))
    }

    /// Receptor de dispatch (`R-I27`): exige e valida `CallToken` Ed25519 (presença,
    /// assinatura, escopo, expiração e uso único anti-replay) e exige verificação
    /// *fail-closed* da `status-list` de revogação (`R-I35`) antes de invocar o executor.
    /// Falha fechado com [`crate::warden::WardenError::StatusListUnavailable`] se
    /// `revocation_status_list` não estiver configurada, estiver indisponível ou stale.
    pub fn receive_tool_dispatch(
        &mut self,
        intent: &WorkIntent,
        tool_address: &str,
        token: Option<&crate::warden::CallToken>,
        now_secs: u64,
    ) -> Result<Vec<u8>, crate::warden::WardenError> {
        let token = token.ok_or(crate::warden::WardenError::MissingCallToken)?;
        let warden = self.warden.as_ref().ok_or_else(|| {
            crate::warden::WardenError::MissingCheckAddress {
                address: tool_address.to_string(),
            }
        })?;
        let op_hex = intent.operation_id().to_hex();
        warden.verify_call_token(Some(token), tool_address, &op_hex, now_secs)?;
        // R-I35: verificação obrigatória fail-closed da status-list imediatamente antes da execução da tool.
        let status_list = self.revocation_status_list.as_ref().ok_or_else(|| {
            crate::warden::WardenError::StatusListUnavailable {
                reason: "status-list de revogação não configurada no CapabilityBroker".to_string(),
            }
        })?;
        match status_list.is_revoked(&token.claims.grant_id, now_secs) {
            Ok(true) => {
                return Err(crate::warden::WardenError::GrantPermanentlyRevoked {
                    grant_id: token.claims.grant_id.clone(),
                });
            }
            Ok(false) => {}
            Err(err) => {
                return Err(crate::warden::WardenError::StatusListUnavailable {
                    reason: err.to_string(),
                });
            }
        }
        self.executor
            .execute(intent)
            .map_err(|reason| crate::warden::WardenError::DispatchExecutionFailed { reason })
    }

    /// Acopla uma política P9 e um [`ScopeEnforcer`] explícito ao broker.
    pub fn with_scope_enforcement(
        mut self,
        policy: ScopePolicy,
        enforcer: Arc<dyn ScopeEnforcer>,
    ) -> Self {
        self.scope_policy = Some(policy);
        self.scope_enforcer = Some(enforcer);
        self
    }

    /// Acopla o avaliador determinístico canônico [`DeterministicScopeEnforcer`] com `policy`.
    pub fn with_default_scope_enforcement(self, policy: ScopePolicy) -> Self {
        self.with_scope_enforcement(policy, Arc::new(DeterministicScopeEnforcer))
    }

    /// Retorna todos os recibos canônicos `SPT-Txn` emitidos (`ALLOW` e `DENY`).
    pub fn spt_txn_receipts(&self) -> &[SptTxnReceipt] {
        &self.spt_txn_receipts
    }

    pub fn with_agi_metrics(mut self, metrics: crate::agi_gate::AgiAuthorizationMetrics) -> Self {
        self.agi_metrics = Some(metrics);
        self
    }

    pub fn with_constitutional_attestation(
        mut self,
        attestation: crate::SignedConstitutionalAttestation,
    ) -> Self {
        self.constitutional_attestation = Some(attestation);
        self
    }

    async fn authorize_broker_admitted<E: EvidenceReader>(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
    ) -> AuthorizationDecision {
        if let Some(attestation) = &self.constitutional_attestation {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            return self
                .gate
                .authorize_admitted_with_attestation(
                    intent,
                    worker,
                    policy,
                    evidence,
                    attestation,
                    now,
                )
                .await;
        }
        match &self.agi_metrics {
            Some(metrics) => {
                self.gate
                    .authorize_admitted_with_metrics(intent, worker, policy, evidence, metrics)
                    .await
            }
            None => {
                self.gate
                    .authorize_admitted(intent, worker, policy, evidence)
                    .await
            }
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
        if self.scope_policy.is_some() || self.scope_enforcer.is_some() {
            return Err(
                "FAIL_CLOSED: P9 scope enforcement ativo bloqueia execute_payment sem avaliação de escopo"
                    .into(),
            );
        }
        self.journal.check_global_kill_switch()?;
        // Ordem canônica: safety -> token -> execution.
        if let Err(AuthorizationDecision::Reject { reason }) =
            self.gate.check_safety_pre_dispatch(intent).await
        {
            return Err(reason);
        }
        if let Some(warden) = &self.warden {
            let now_secs = current_unix_secs();
            let address = format!("tool:{}", crate::intent_action_name(&intent.intent_type));
            let op_hex = intent.operation_id().to_hex();
            let token = warden
                .check_address(&address, &policy.policy_id, &op_hex, now_secs)
                .map_err(|e| e.to_string())?;
            warden
                .verify_call_token(Some(&token), &address, &op_hex, now_secs)
                .map_err(|e| e.to_string())?;
        }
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
            .authorize_broker_admitted(intent, worker, policy, evidence)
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
    /// Executa um despacho protegido por **P9 Scope Enforcement** (`R-I01..R-I03`,
    /// `R-I13..R-I15`, `R-I19..R-I21`) acoplado ao [`CapabilityBroker`].
    ///
    /// Ordem canônica: `kill_switch -> safety -> P9 scope enforcement -> token/gate -> journal -> executor`.
    /// Emite e registra recibo canônico `SPT-Txn` (RFC 8785 JCS + SHA-256) tanto em `ALLOW` quanto em `DENY`;
    /// falha fechado se o recibo estiver ausente ou adulterado (`R-I19`) ou se `delegation_depth > max_delegation_depth` (`R-I21`).
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_scoped<E: EvidenceReader>(
        &mut self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        proof: &ActionProof,
        trust: &Trust,
        scope_context: &ScopeDispatchContext,
    ) -> Result<ScopedDispatchResult, String> {
        self.journal.check_global_kill_switch()?;
        // Ordem canônica: safety -> scope -> token -> execution.
        if let Err(AuthorizationDecision::Reject { reason }) =
            self.gate.check_safety_pre_dispatch(intent).await
        {
            return Err(reason);
        }
        let (Some(scope_policy), Some(scope_enforcer)) =
            (self.scope_policy.as_ref(), self.scope_enforcer.as_ref())
        else {
            return Err(
                "FAIL_CLOSED: P9 scope enforcement não configurado no CapabilityBroker".into(),
            );
        };
        let request = ScopeEvaluationRequest {
            principal: intent.requested_by.clone(),
            action: intent_action_name(&intent.intent_type).to_string(),
            target_scope: policy.policy_id.clone(),
            operation_id: hex::encode(intent.operation_id().0),
            scope_tier: scope_context.scope_tier,
            raw_scope_tier: scope_context.raw_scope_tier.clone(),
            reversible: scope_context.reversible,
            inverse_action: scope_context.inverse_action.clone(),
            explicit_elevation: scope_context.explicit_elevation,
            provenance: scope_context.provenance.clone(),
            delegation_depth: scope_context.delegation_depth,
            evaluated_at_unix: scope_context.evaluated_at_unix,
            grant_id: scope_context.grant_id.clone(),
            grant_ttl: scope_context.grant_ttl.clone(),
            status_list_snapshot: scope_context.status_list_snapshot.clone(),
        };
        let outcome = scope_enforcer.evaluate(scope_policy, &request);
        let spt_txn_receipt = match verify_consumer_scope_outcome(scope_policy, &request, outcome) {
            ConsumerScopeVerdict::Allow(receipt) => {
                self.spt_txn_receipts.push(receipt.clone());
                receipt
            }
            ConsumerScopeVerdict::Deny {
                reason,
                receipt: maybe_receipt,
            } => {
                if let Some(receipt) = maybe_receipt {
                    self.spt_txn_receipts.push(receipt);
                }
                return Err(reason.to_string());
            }
        };
        let execution_receipt = self
            .execute_after_safety(intent, worker, policy, evidence, proof, trust)
            .await?;
        Ok(ScopedDispatchResult {
            execution_receipt,
            spt_txn_receipt,
        })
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
        if self.scope_policy.is_some() || self.scope_enforcer.is_some() {
            return Err(
                "FAIL_CLOSED: P9 scope enforcement ativo exige despacho via execute_scoped com contexto de escopo e proveniência"
                    .into(),
            );
        }
        self.journal.check_global_kill_switch()?;
        // Ordem canônica: safety -> token -> execution.
        if let Err(AuthorizationDecision::Reject { reason }) =
            self.gate.check_safety_pre_dispatch(intent).await
        {
            return Err(reason);
        }
        self.execute_after_safety(intent, worker, policy, evidence, proof, trust)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_after_safety<E: EvidenceReader>(
        &mut self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        proof: &ActionProof,
        trust: &Trust,
    ) -> Result<Vec<u8>, String> {
        if let Some(warden) = &self.warden {
            let now_secs = current_unix_secs();
            let address = format!("tool:{}", crate::intent_action_name(&intent.intent_type));
            let op_hex = intent.operation_id().to_hex();
            let token = warden
                .check_address(&address, &policy.policy_id, &op_hex, now_secs)
                .map_err(|e| e.to_string())?;
            warden
                .verify_call_token(Some(&token), &address, &op_hex, now_secs)
                .map_err(|e| e.to_string())?;
        }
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
        // Context/worker evidence may be refreshed on a retry. The immutable
        // dispatch binding instead fixes principal, parameters, mandate and policy.
        let mut bytes = intent.parameters_digest.0.to_vec();
        bytes.extend_from_slice(&mandate.0);
        bytes.extend_from_slice(&policy.policy_digest.0);
        if let Some(request) = &authenticated {
            bytes.extend_from_slice(&request.signed_intent.intent.policy_digest);
        }
        let binding = Digest32::blake3(b"AKG:BROKER:DISPATCH:v1\0", &bytes);
        let id = intent.operation_id();
        let binding_key = (intent.requested_by.clone(), id, binding);
        let is_idempotent_retry = match self
            .authorize_broker_admitted(intent, worker, policy, evidence)
            .await
        {
            AuthorizationDecision::Allow {
                authorization_ref: _,
            } => {
                self.authorized_bindings.insert(binding_key);
                false
            }
            AuthorizationDecision::Reject { reason }
                if reason.starts_with("INV-ARKHE-07:")
                    && self.authorized_bindings.contains(&binding_key) =>
            {
                true
            }
            AuthorizationDecision::Reject { reason } => return Err(reason),
        };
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
            Reservation::Acquired if is_idempotent_retry => {
                return Err(
                    "INV-ARKHE-07: idempotent retry attempted without existing journal slot".into(),
                )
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

fn current_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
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
    agi_metrics: Option<crate::agi_gate::AgiAuthorizationMetrics>,
    warden: Option<Arc<dyn crate::warden::WardenCheckAddress>>,
    scope_policy: Option<ScopePolicy>,
    scope_enforcer: Option<Arc<dyn ScopeEnforcer>>,
    spt_txn_receipts: std::sync::Mutex<Vec<SptTxnReceipt>>,
}

impl<R: PolicyResolver, J: AsyncDispatchJournal, X: AsyncCapabilityExecutor>
    AsyncCapabilityBroker<R, J, X>
{
    pub fn new(gate: ContainmentGate<R>, journal: J, executor: X) -> Self {
        Self {
            gate,
            journal,
            executor,
            agi_metrics: None,
            warden: None,
            scope_policy: None,
            scope_enforcer: None,
            spt_txn_receipts: std::sync::Mutex::new(Vec::new()),
        }
    }

    pub fn with_warden(mut self, warden: Arc<dyn crate::warden::WardenCheckAddress>) -> Self {
        self.warden = Some(warden);
        self
    }

    /// Acopla uma política P9 e um [`ScopeEnforcer`] explícito ao broker assíncrono.
    pub fn with_scope_enforcement(
        mut self,
        policy: ScopePolicy,
        enforcer: Arc<dyn ScopeEnforcer>,
    ) -> Self {
        self.scope_policy = Some(policy);
        self.scope_enforcer = Some(enforcer);
        self
    }

    /// Acopla o avaliador determinístico canônico [`DeterministicScopeEnforcer`] com `policy`.
    pub fn with_default_scope_enforcement(self, policy: ScopePolicy) -> Self {
        self.with_scope_enforcement(policy, Arc::new(DeterministicScopeEnforcer))
    }

    /// Retorna cópia dos recibos canônicos `SPT-Txn` emitidos (`ALLOW` e `DENY`).
    pub fn spt_txn_receipts(&self) -> Result<Vec<SptTxnReceipt>, String> {
        self.spt_txn_receipts
            .lock()
            .map(|guard| guard.clone())
            .map_err(|_| "FAIL_CLOSED: lock de recibos SPT-Txn envenenado".to_string())
    }
    pub fn with_agi_metrics(mut self, metrics: crate::agi_gate::AgiAuthorizationMetrics) -> Self {
        self.agi_metrics = Some(metrics);
        self
    }

    async fn authorize_broker_admitted<E: EvidenceReader>(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
    ) -> AuthorizationDecision {
        match &self.agi_metrics {
            Some(metrics) => {
                self.gate
                    .authorize_admitted_with_metrics(intent, worker, policy, evidence, metrics)
                    .await
            }
            None => {
                self.gate
                    .authorize_admitted(intent, worker, policy, evidence)
                    .await
            }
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
        if self.scope_policy.is_some() || self.scope_enforcer.is_some() {
            return Err(
                "FAIL_CLOSED: P9 scope enforcement ativo bloqueia execute_payment sem avaliação de escopo"
                    .into(),
            );
        }
        self.journal.check_global_kill_switch().await?;
        // Ordem canônica: safety -> token -> execution.
        if let Err(AuthorizationDecision::Reject { reason }) =
            self.gate.check_safety_pre_dispatch(intent).await
        {
            return Err(reason);
        }
        if let Some(warden) = &self.warden {
            let now_secs = current_unix_secs();
            let address = format!("tool:{}", crate::intent_action_name(&intent.intent_type));
            let op_hex = intent.operation_id().to_hex();
            let token = warden
                .check_address(&address, &policy.policy_id, &op_hex, now_secs)
                .map_err(|e| e.to_string())?;
            warden
                .verify_call_token(Some(&token), &address, &op_hex, now_secs)
                .map_err(|e| e.to_string())?;
        }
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
            .authorize_broker_admitted(intent, worker, policy, evidence)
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

    /// Executa despacho assíncrono protegido por **P9 Scope Enforcement**.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_scoped<E: EvidenceReader>(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        proof: &ActionProof,
        trust: &Trust,
        scope_context: &ScopeDispatchContext,
    ) -> Result<ScopedDispatchResult, String> {
        self.journal.check_global_kill_switch().await?;
        // Ordem canônica: safety -> scope -> token -> execution.
        if let Err(AuthorizationDecision::Reject { reason }) =
            self.gate.check_safety_pre_dispatch(intent).await
        {
            return Err(reason);
        }
        let (Some(scope_policy), Some(scope_enforcer)) =
            (self.scope_policy.as_ref(), self.scope_enforcer.as_ref())
        else {
            return Err(
                "FAIL_CLOSED: P9 scope enforcement não configurado no AsyncCapabilityBroker".into(),
            );
        };
        let request = ScopeEvaluationRequest {
            principal: intent.requested_by.clone(),
            action: intent_action_name(&intent.intent_type).to_string(),
            target_scope: policy.policy_id.clone(),
            operation_id: hex::encode(intent.operation_id().0),
            scope_tier: scope_context.scope_tier,
            raw_scope_tier: scope_context.raw_scope_tier.clone(),
            reversible: scope_context.reversible,
            inverse_action: scope_context.inverse_action.clone(),
            explicit_elevation: scope_context.explicit_elevation,
            provenance: scope_context.provenance.clone(),
            delegation_depth: scope_context.delegation_depth,
            evaluated_at_unix: scope_context.evaluated_at_unix,
            grant_id: scope_context.grant_id.clone(),
            grant_ttl: scope_context.grant_ttl.clone(),
            status_list_snapshot: scope_context.status_list_snapshot.clone(),
        };
        let outcome = scope_enforcer.evaluate(scope_policy, &request);
        let spt_txn_receipt = match verify_consumer_scope_outcome(scope_policy, &request, outcome) {
            ConsumerScopeVerdict::Allow(receipt) => {
                let mut guard = self
                    .spt_txn_receipts
                    .lock()
                    .map_err(|_| "FAIL_CLOSED: lock de recibos SPT-Txn envenenado".to_string())?;
                guard.push(receipt.clone());
                receipt
            }
            ConsumerScopeVerdict::Deny {
                reason,
                receipt: maybe_receipt,
            } => {
                if let Some(receipt) = maybe_receipt {
                    if let Ok(mut guard) = self.spt_txn_receipts.lock() {
                        guard.push(receipt);
                    }
                }
                return Err(reason.to_string());
            }
        };
        let execution_receipt = self
            .execute_after_safety(intent, worker, policy, evidence, proof, trust)
            .await?;
        Ok(ScopedDispatchResult {
            execution_receipt,
            spt_txn_receipt,
        })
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
        if self.scope_policy.is_some() || self.scope_enforcer.is_some() {
            return Err(
                "FAIL_CLOSED: P9 scope enforcement ativo exige despacho via execute_scoped com contexto de escopo e proveniência"
                    .into(),
            );
        }
        self.journal.check_global_kill_switch().await?;
        // Ordem canônica: safety -> token -> execution.
        if let Err(AuthorizationDecision::Reject { reason }) =
            self.gate.check_safety_pre_dispatch(intent).await
        {
            return Err(reason);
        }
        self.execute_after_safety(intent, worker, policy, evidence, proof, trust)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_after_safety<E: EvidenceReader>(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        proof: &ActionProof,
        trust: &Trust,
    ) -> Result<Vec<u8>, String> {
        if let Some(warden) = &self.warden {
            let now_secs = current_unix_secs();
            let address = format!("tool:{}", crate::intent_action_name(&intent.intent_type));
            let op_hex = intent.operation_id().to_hex();
            let token = warden
                .check_address(&address, &policy.policy_id, &op_hex, now_secs)
                .map_err(|e| e.to_string())?;
            warden
                .verify_call_token(Some(&token), &address, &op_hex, now_secs)
                .map_err(|e| e.to_string())?;
        }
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
            .authorize_broker_admitted(intent, worker, policy, evidence)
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

    #[tokio::test]
    async fn broker_enforces_safety_before_token_verification() {
        struct AllowResolver;
        impl PolicyResolver for AllowResolver {
            fn resolve(
                &self,
                _: &WorkIntent,
                _: &PolicyBinding,
            ) -> arkhe_governance::PolicyVerdict {
                arkhe_governance::PolicyVerdict::Allow
            }
        }
        struct EmptyEvidence;
        #[async_trait::async_trait]
        impl EvidenceReader for EmptyEvidence {
            async fn get(
                &self,
                _: Digest32,
            ) -> Result<Option<arkhe_core::evidence::EvidenceEnvelope>, String> {
                Ok(None)
            }
        }
        struct DummyJournal;
        impl DispatchJournal for DummyJournal {
            fn reserve(
                &mut self,
                _: &str,
                _: Digest32,
                _: Digest32,
            ) -> Result<Reservation, String> {
                Ok(Reservation::Acquired)
            }
            fn reserve_authenticated(
                &mut self,
                _: &str,
                _: Digest32,
                _: Digest32,
                _: Digest32,
            ) -> Result<Reservation, String> {
                Ok(Reservation::Acquired)
            }
            fn reserve_payment(
                &mut self,
                _: &str,
                _: Digest32,
                _: Digest32,
                _: Digest32,
                _: Option<Digest32>,
            ) -> Result<Reservation, String> {
                Ok(Reservation::Acquired)
            }
            fn complete(
                &mut self,
                _: &str,
                _: Digest32,
                _: Digest32,
                _: &[u8],
            ) -> Result<(), String> {
                Ok(())
            }
        }

        // Gate sem SafetyPlaneClient configurado deve falhar fechado na etapa `safety`
        // ANTES de validar `policy_digest != trust.policy_digest` ou `action_proof::verify`.
        let gate = ContainmentGate::new(AllowResolver);
        let mut broker = CapabilityBroker::new(gate, DummyJournal, ExecuteOnlyExecutor);
        let intent = WorkIntent {
            intent_type: WorkIntentType::Publish,
            requested_by: "agent-order".into(),
            request_identity: RequestIdentity::new(b"req-order"),
            target: Digest32([1; 32]),
            parameters_digest: Digest32([2; 32]),
            context: vec![],
            context_refs: vec![],
            claimed_created_at: 100,
        };
        let worker = WorkerExecutionRecord {
            classification: None,
            operation: Some(arkhe_core::worker::CognitiveOperation::Analyze),
            module_id: "m".into(),
            module_version: "1".into(),
            input_digest: Digest32([3; 32]),
            output_digest: Digest32([2; 32]),
            evidence_refs: vec![],
            confidence_bps: Some(9000),
            uncertainty_note: None,
            execution_id: "e1".into(),
            formal_invariant_proof: None,
        };
        let policy = PolicyBinding {
            policy_id: "p1".into(),
            version: 1,
            policy_digest: Digest32([4; 32]),
        };
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x11u8; 32]);
        let checkpoint = arkhe_verify_core::action_proof::Checkpoint {
            profile_digest: "00".repeat(32),
            root: [0u8; 32],
            leaf_count: 1,
            issued_at: 90,
        };
        let mismatched_trust = Trust {
            mandate_key: key.verifying_key(),
            log_key: key.verifying_key(),
            policy_digest: Digest32([9; 32]),
            checkpoint: checkpoint.clone(),
            now: 100,
            max_checkpoint_age: 100,
        };
        let dummy_proof = ActionProof {
            mandate: arkhe_verify_core::action_proof::Mandate {
                profile: "test".into(),
                requested_by: intent.requested_by.clone(),
                intent_type: intent.intent_type.clone(),
                operation_id: intent.operation_id(),
                target: intent.target,
                policy_digest: policy.policy_digest,
                allowed_parameters: vec![intent.parameters_digest],
                issued_at: 90,
                expires_at: 200,
            },
            mandate_signature: vec![0u8; 64],
            checkpoint_signature: vec![0u8; 64],
            checkpoint,
            leaf_index: 0,
            proof: arkhe_verify_core::mmr::Mmr::from_raw_leaves(&[b"dummy".as_slice()])
                .generate_proof(0)
                .expect("dummy mmr proof"),
        };

        let exec_err = broker
            .execute(
                &intent,
                &worker,
                &policy,
                &EmptyEvidence,
                &dummy_proof,
                &mismatched_trust,
            )
            .await
            .expect_err("safety deve vetar antes da validação de token/mandate");
        assert!(
            exec_err.contains("safety plane"),
            "esperado veto de safety antes de token/policy mismatch, obtido: {exec_err}"
        );

        let pay_err = broker
            .execute_payment(&intent, &worker, &policy, &EmptyEvidence)
            .await
            .expect_err("safety deve vetar execute_payment antes de predicado/token");
        assert!(
            pay_err.contains("safety plane"),
            "esperado veto de safety em execute_payment, obtido: {pay_err}"
        );
    }
}

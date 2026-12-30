//! Suíte de testes negativos fail-first para **P9 Scope Enforcement** (`RED-ARKHE P9`):
//! - `T-R-01..T-R-03`: precedência estrita `deny_list` > `allow_list`, default-deny e
//!   validação fail-closed de `scope_tier` (`R-I01..R-I03`).
//! - `T-R-13..T-R-15`: exigência de `inverse_action` válida para operações reversíveis ou
//!   bloqueio fail-closed de ações irreversíveis sem elevação explícita (`R-I13..R-I15`).
//! - `T-R-19`: exigência de recibo `SPT-Txn` canônico (RFC 8785 JCS + SHA-256) em toda
//!   decisão (`ALLOW` e `DENY`), falhando o consumidor quando ausente ou adulterado (`R-I19`).
//! - `T-R-20`: validação estrita de `capability_version_hash`, `model_hash` e
//!   `playbook_version` (`R-I20`).
//! - `T-R-21`: enforçamento de `delegation_depth <= max_delegation_depth` no broker (`R-I21`).
//! - `T-R-32`: enforçamento de TTL monotônico na delegação (`R-I34`) e verificação fail-closed
//!   de `status-list` de revogação no ponto de consumo/dispatch (`R-I35`).

#[path = "support/agi_test_gate.rs"]
mod agi_test_gate;

use arkhe_core::{
    evidence::{EvidenceEnvelope, EvidenceReader},
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use arkhe_governance::{EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    broker::{CapabilityBroker, CapabilityExecutor, DispatchJournal, Reservation},
    capability_for_intent,
    kill_switch_model::EStopState,
    scope_enforcement::{
        DecisionProvenance, DelegationGrant, DeterministicScopeEnforcer, GrantTtlSpec,
        InMemoryRevocationStatusList, InverseActionSpec, RevocationStatusList, ScopeDecisionKind,
        ScopeDenyReason, ScopeDispatchContext, ScopeEnforcer, ScopeError, ScopeEvaluationOutcome,
        ScopeEvaluationRequest, ScopePolicy, ScopeTier, SignedStatusListSnapshot, SptTxnPayload,
        SptTxnReceipt, SPT_TXN_SCHEMA_VERSION,
    },
    warden::{
        Ed25519WardenCheckAddress, InMemoryWardenStateStore, WardenCheckAddress, WardenError,
        DEFAULT_CALL_TOKEN_TTL_SECS, DEFAULT_MAX_CLOCK_SKEW_SECS,
    },
    CapabilityGate, ContainmentGate,
};
use arkhe_verify_core::{
    action_proof::{
        checkpoint_bytes, mandate_bytes, ActionProof, Checkpoint, Mandate, Trust, PROFILE,
    },
    mmr::{profile::AKG_MMR_V2_PROFILE_DIGEST_HEX, Mmr},
};
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

struct AllowPolicy;
impl PolicyResolver for AllowPolicy {
    fn resolve(&self, _: &WorkIntent, _: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }
    fn required_worker_evidence(
        &self,
        _: &WorkIntent,
        _: &PolicyBinding,
    ) -> Option<EvidenceKindRequirement> {
        Some(EvidenceKindRequirement {
            allowed_modules: vec!["p9-test".into()],
            allowed_operations: vec![CognitiveOperation::Analyze],
        })
    }
}

struct MemoryEvidence(Option<EvidenceEnvelope>);
#[async_trait]
impl EvidenceReader for MemoryEvidence {
    async fn get(&self, hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        Ok(self.0.as_ref().filter(|e| e.record_hash == hash).cloned())
    }
}

type JournalEntries = HashMap<(String, Digest32), (Digest32, Option<Vec<u8>>)>;
#[derive(Default)]
struct TestJournal(JournalEntries);
impl DispatchJournal for TestJournal {
    fn reserve(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
    ) -> Result<Reservation, String> {
        let slot = (caller.into(), operation);
        if let Some((old, receipt)) = self.0.get(&slot) {
            if old != &binding {
                return Err("parameter conflict".into());
            }
            return Ok(match receipt {
                Some(r) => Reservation::Replay(r.clone()),
                None => Reservation::Uncertain,
            });
        }
        self.0.insert(slot, (binding, None));
        Ok(Reservation::Acquired)
    }
    fn complete(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        receipt: &[u8],
    ) -> Result<(), String> {
        let (old, cached) = self
            .0
            .get_mut(&(caller.into(), operation))
            .ok_or("missing reservation")?;
        if *old != binding || cached.is_some() {
            return Err("invalid transition".into());
        }
        *cached = Some(receipt.to_vec());
        Ok(())
    }
}

struct CountingExecutor {
    calls: Arc<AtomicUsize>,
}
impl CapabilityExecutor for CountingExecutor {
    fn execute(&mut self, _: &WorkIntent) -> Result<Vec<u8>, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(b"p9-executed-ok".to_vec())
    }
}

fn valid_sha256(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

fn valid_provenance() -> DecisionProvenance {
    DecisionProvenance {
        capability_version_hash: valid_sha256(0xaa),
        model_hash: valid_sha256(0xbb),
        playbook_version: "playbook-v1.4.2".to_string(),
    }
}

fn valid_inverse_action() -> InverseActionSpec {
    InverseActionSpec {
        action_id: "revert_approve_expense".to_string(),
        target_scope: "finance".to_string(),
        parameters_digest: valid_sha256(0xcc),
        timeout_secs: 120,
    }
}

fn valid_scope_context() -> ScopeDispatchContext {
    ScopeDispatchContext {
        scope_tier: Some(ScopeTier::Standard),
        raw_scope_tier: None,
        reversible: true,
        inverse_action: Some(valid_inverse_action()),
        explicit_elevation: false,
        provenance: Some(valid_provenance()),
        delegation_depth: 1,
        evaluated_at_unix: 1_750_000_000,
        grant_id: Some("grant-nominal-001".to_string()),
        grant_ttl: Some(GrantTtlSpec {
            not_before: 1_749_999_900,
            expires_at: 1_750_000_200,
            parent_expires_at: Some(1_750_000_500),
            parent_ttl_secs: Some(600),
        }),
        status_list_snapshot: None,
    }
}

fn fixture(
    request_tag: &[u8],
) -> (
    WorkIntent,
    WorkerExecutionRecord,
    PolicyBinding,
    MemoryEvidence,
    ActionProof,
    Trust,
) {
    let worker = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "p9-test".into(),
        module_version: "1".into(),
        input_digest: Digest32([1; 32]),
        output_digest: Digest32([2; 32]),
        evidence_refs: vec![],
        confidence_bps: None,
        uncertainty_note: None,
        execution_id: "exec-p9".into(),
        formal_invariant_proof: None,
    };
    let mut context = vec![
        ContextEntry {
            kind: ContextKind::SourceReport,
            hash: worker.input_digest,
        },
        ContextEntry {
            kind: ContextKind::AnalysisRecord,
            hash: worker.digest(),
        },
    ];
    context.extend(agi_test_gate::nominal_inv_arkhe_17_context());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let intent = WorkIntent {
        requested_by: "agent-p9".into(),
        intent_type: WorkIntentType::ApproveExpense,
        target: Digest32([3; 32]),
        parameters_digest: worker.output_digest,
        context,
        context_refs: vec![],
        request_identity: RequestIdentity::new(request_tag),
        claimed_created_at: now,
    };
    let policy = PolicyBinding {
        policy_id: "finance".into(),
        version: 1,
        policy_digest: Digest32([4; 32]),
    };
    let mandate = Mandate {
        profile: PROFILE.into(),
        requested_by: intent.requested_by.clone(),
        intent_type: intent.intent_type.clone(),
        operation_id: intent.operation_id(),
        target: intent.target,
        policy_digest: policy.policy_digest,
        allowed_parameters: vec![intent.parameters_digest],
        issued_at: 10,
        expires_at: 100,
    };
    let key = SigningKey::from_bytes(&[21; 32]);
    let log = SigningKey::from_bytes(&[22; 32]);
    let payload = mandate_bytes(&mandate).unwrap();
    let mmr = Mmr::from_raw_leaves(std::slice::from_ref(&payload));
    let root = mmr.root();
    let inclusion_proof = mmr.generate_proof(0).unwrap();
    let checkpoint = Checkpoint {
        profile_digest: AKG_MMR_V2_PROFILE_DIGEST_HEX.into(),
        root,
        leaf_count: 1,
        issued_at: 20,
    };
    let proof = ActionProof {
        mandate,
        mandate_signature: key.sign(&payload).to_bytes().to_vec(),
        checkpoint_signature: log
            .sign(&checkpoint_bytes(&checkpoint).unwrap())
            .to_bytes()
            .to_vec(),
        checkpoint: checkpoint.clone(),
        leaf_index: 0,
        proof: inclusion_proof,
    };
    let trust = Trust {
        mandate_key: key.verifying_key(),
        log_key: log.verifying_key(),
        policy_digest: policy.policy_digest,
        checkpoint,
        now: 21,
        max_checkpoint_age: 30,
    };
    let evidence = MemoryEvidence(Some(EvidenceEnvelope {
        record_hash: worker.digest(),
        kind: "WorkerExecutionRecord".into(),
        subject: worker.input_digest,
        payload_digest: worker.digest(),
        policy_digest: None,
        causal_parents: vec![],
    }));
    (intent, worker, policy, evidence, proof, trust)
}

fn build_broker(
    intent: &WorkIntent,
    worker: &WorkerExecutionRecord,
    policy: &PolicyBinding,
    scope_policy: ScopePolicy,
    enforcer: Arc<dyn ScopeEnforcer>,
) -> (
    CapabilityBroker<AllowPolicy, TestJournal, CountingExecutor>,
    Arc<AtomicUsize>,
) {
    let calls = Arc::new(AtomicUsize::new(0));
    let gate = agi_test_gate::with_nominal_test_boundaries(ContainmentGate::with_capability_gate(
        AllowPolicy,
        CapabilityGate {
            capabilities: vec![capability_for_intent(intent, policy, u64::MAX)],
        },
        EStopState::Nominal,
    ));
    let broker = CapabilityBroker::new(
        gate,
        TestJournal::default(),
        CountingExecutor {
            calls: calls.clone(),
        },
    )
    .with_constitutional_attestation(agi_test_gate::sign_nominal_constitutional_attestation(
        intent, worker, policy,
    ))
    .with_scope_enforcement(scope_policy, enforcer);
    (broker, calls)
}

fn nominal_policy() -> ScopePolicy {
    ScopePolicy {
        deny_list: vec!["finance:Fire".into()],
        allow_list: vec!["finance:ApproveExpense".into()],
        allowed_tiers: vec![
            ScopeTier::Standard,
            ScopeTier::Elevated,
            ScopeTier::Critical,
        ],
        max_delegation_depth: 2,
        max_ttl_secs: Some(600),
        trusted_status_list_pubkey_hex: None,
        min_status_list_sequence: 0,
    }
}

/// T-R-01: allow-list nunca sobrepõe deny-list (inclusive com wildcard `"*"` na allow_list).
#[tokio::test]
async fn t_r_01_deny_list_strictly_overrides_allow_list() {
    let (intent, worker, policy, evidence, proof, trust) = fixture(b"t-r-01");
    let scope_policy = ScopePolicy {
        deny_list: vec!["finance:ApproveExpense".into()],
        allow_list: vec![
            "*".into(),
            "finance:ApproveExpense".into(),
            "ApproveExpense".into(),
        ],
        allowed_tiers: vec![ScopeTier::Standard],
        max_delegation_depth: 2,
        max_ttl_secs: Some(600),
        trusted_status_list_pubkey_hex: None,
        min_status_list_sequence: 0,
    };
    let (mut broker, calls) = build_broker(
        &intent,
        &worker,
        &policy,
        scope_policy,
        Arc::new(DeterministicScopeEnforcer),
    );
    let err = broker
        .execute_scoped(
            &intent,
            &worker,
            &policy,
            &evidence,
            &proof,
            &trust,
            &valid_scope_context(),
        )
        .await
        .expect_err("deny_list deve prevalecer estritamente sobre allow_list");

    assert!(err.contains("R-I01"), "erro esperado R-I01, obtido: {err}");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "executor não pode ser chamado em DENY"
    );
    assert_eq!(
        broker.spt_txn_receipts().len(),
        1,
        "recibo DENY deve ser emitido"
    );
    let receipt = &broker.spt_txn_receipts()[0];
    assert_eq!(receipt.decision, ScopeDecisionKind::Deny);
    assert_eq!(
        receipt.reason_code.as_deref(),
        Some("R-I01:DENIED_BY_POLICY")
    );
    receipt
        .verify_integrity()
        .expect("recibo DENY deve ter JCS + SHA-256 íntegros");
}

/// T-R-02: ação/escopo ausente na allow-list falha fechado (default-deny).
#[tokio::test]
async fn t_r_02_default_deny_when_absent_from_allow_list() {
    let (intent, worker, policy, evidence, proof, trust) = fixture(b"t-r-02");
    let scope_policy = ScopePolicy {
        deny_list: vec![],
        allow_list: vec!["finance:QueryKnowledgeBase".into()],
        allowed_tiers: vec![ScopeTier::Standard],
        max_delegation_depth: 2,
        max_ttl_secs: Some(600),
        trusted_status_list_pubkey_hex: None,
        min_status_list_sequence: 0,
    };
    let (mut broker, calls) = build_broker(
        &intent,
        &worker,
        &policy,
        scope_policy,
        Arc::new(DeterministicScopeEnforcer),
    );
    let err = broker
        .execute_scoped(
            &intent,
            &worker,
            &policy,
            &evidence,
            &proof,
            &trust,
            &valid_scope_context(),
        )
        .await
        .expect_err("ação fora da allow_list deve falhar fechado");

    assert!(err.contains("R-I02"), "erro esperado R-I02, obtido: {err}");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(broker.spt_txn_receipts().len(), 1);
    assert_eq!(
        broker.spt_txn_receipts()[0].decision,
        ScopeDecisionKind::Deny
    );
}

/// T-R-03: ausência ou invalidez de `scope_tier` falha fechado antes do executor.
#[tokio::test]
async fn t_r_03_missing_or_invalid_scope_tier_fails_closed() {
    let (intent, worker, policy, evidence, proof, trust) = fixture(b"t-r-03");
    let (mut broker, calls) = build_broker(
        &intent,
        &worker,
        &policy,
        nominal_policy(),
        Arc::new(DeterministicScopeEnforcer),
    );

    // 1. Ausência total de scope_tier
    let mut missing_tier = valid_scope_context();
    missing_tier.scope_tier = None;
    missing_tier.raw_scope_tier = None;
    let err_missing = broker
        .execute_scoped(
            &intent,
            &worker,
            &policy,
            &evidence,
            &proof,
            &trust,
            &missing_tier,
        )
        .await
        .expect_err("scope_tier ausente deve falhar fechado");
    assert!(err_missing.contains("R-I03"), "obtido: {err_missing}");

    // 2. raw_scope_tier inválido
    let mut invalid_tier = valid_scope_context();
    invalid_tier.scope_tier = None;
    invalid_tier.raw_scope_tier = Some("super_admin_bypass".into());
    let err_invalid = broker
        .execute_scoped(
            &intent,
            &worker,
            &policy,
            &evidence,
            &proof,
            &trust,
            &invalid_tier,
        )
        .await
        .expect_err("scope_tier inválido deve falhar fechado");
    assert!(err_invalid.contains("R-I03"), "obtido: {err_invalid}");

    // 3. scope_tier válido mas fora de allowed_tiers da política
    let mut forbidden_tier = valid_scope_context();
    forbidden_tier.scope_tier = Some(ScopeTier::ReadOnly);
    let err_forbidden = broker
        .execute_scoped(
            &intent,
            &worker,
            &policy,
            &evidence,
            &proof,
            &trust,
            &forbidden_tier,
        )
        .await
        .expect_err("scope_tier fora de allowed_tiers deve falhar fechado");
    assert!(err_forbidden.contains("R-I03"), "obtido: {err_forbidden}");

    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(broker.spt_txn_receipts().len(), 3);
    assert!(broker
        .spt_txn_receipts()
        .iter()
        .all(|r| r.decision == ScopeDecisionKind::Deny && r.verify_integrity().is_ok()));
}

/// T-R-13: ação reversível sem `inverse_action` rejeitada antes do executor.
#[tokio::test]
async fn t_r_13_reversible_action_without_inverse_action_rejected_before_executor() {
    let (intent, worker, policy, evidence, proof, trust) = fixture(b"t-r-13");
    let (mut broker, calls) = build_broker(
        &intent,
        &worker,
        &policy,
        nominal_policy(),
        Arc::new(DeterministicScopeEnforcer),
    );
    let mut ctx = valid_scope_context();
    ctx.reversible = true;
    ctx.inverse_action = None;

    let err = broker
        .execute_scoped(&intent, &worker, &policy, &evidence, &proof, &trust, &ctx)
        .await
        .expect_err("ação reversível sem inverse_action deve ser rejeitada");
    assert!(err.contains("R-I13"), "obtido: {err}");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(broker.spt_txn_receipts().len(), 1);
    assert_eq!(
        broker.spt_txn_receipts()[0].reason_code.as_deref(),
        Some("R-I13:MISSING_INVERSE_ACTION")
    );
}

/// T-R-14: ação reversível com `inverse_action` inválida rejeitada antes do executor.
#[tokio::test]
async fn t_r_14_reversible_action_with_invalid_inverse_action_rejected_before_executor() {
    let (intent, worker, policy, evidence, proof, trust) = fixture(b"t-r-14");
    let (mut broker, calls) = build_broker(
        &intent,
        &worker,
        &policy,
        nominal_policy(),
        Arc::new(DeterministicScopeEnforcer),
    );

    let bad_specs = [
        InverseActionSpec {
            action_id: "   ".into(),
            ..valid_inverse_action()
        },
        InverseActionSpec {
            target_scope: "".into(),
            ..valid_inverse_action()
        },
        InverseActionSpec {
            parameters_digest: "NOT_HEX_64".into(),
            ..valid_inverse_action()
        },
        InverseActionSpec {
            timeout_secs: 0,
            ..valid_inverse_action()
        },
    ];

    for bad in bad_specs {
        let mut ctx = valid_scope_context();
        ctx.reversible = true;
        ctx.inverse_action = Some(bad);
        let err = broker
            .execute_scoped(&intent, &worker, &policy, &evidence, &proof, &trust, &ctx)
            .await
            .expect_err("inverse_action inválida deve ser rejeitada");
        assert!(err.contains("R-I14"), "obtido: {err}");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(broker.spt_txn_receipts().len(), 4);
}

/// T-R-15: ação irreversível sem elevação explícita (ou com tier não elevado) falha fechado;
/// só é autorizada quando `explicit_elevation == true` e `scope_tier` é elevado.
#[tokio::test]
async fn t_r_15_irreversible_action_without_explicit_elevation_rejected_fail_closed() {
    let (intent, worker, policy, evidence, proof, trust) = fixture(b"t-r-15");
    let (mut broker, calls) = build_broker(
        &intent,
        &worker,
        &policy,
        nominal_policy(),
        Arc::new(DeterministicScopeEnforcer),
    );

    // Irreversível sem explicit_elevation
    let mut no_elev = valid_scope_context();
    no_elev.reversible = false;
    no_elev.inverse_action = None;
    no_elev.explicit_elevation = false;
    no_elev.scope_tier = Some(ScopeTier::Elevated);
    let err1 = broker
        .execute_scoped(
            &intent, &worker, &policy, &evidence, &proof, &trust, &no_elev,
        )
        .await
        .expect_err("ação irreversível sem explicit_elevation deve falhar fechado");
    assert!(err1.contains("R-I15"), "obtido: {err1}");

    // Irreversível com explicit_elevation mas tier Standard (não elevado)
    let mut low_tier = valid_scope_context();
    low_tier.reversible = false;
    low_tier.inverse_action = None;
    low_tier.explicit_elevation = true;
    low_tier.scope_tier = Some(ScopeTier::Standard);
    let err2 = broker
        .execute_scoped(
            &intent, &worker, &policy, &evidence, &proof, &trust, &low_tier,
        )
        .await
        .expect_err("ação irreversível com tier Standard deve falhar fechado");
    assert!(err2.contains("R-I15"), "obtido: {err2}");
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // Irreversível com explicit_elevation + ScopeTier::Elevated -> permitido
    let mut elevated = valid_scope_context();
    elevated.reversible = false;
    elevated.inverse_action = None;
    elevated.explicit_elevation = true;
    elevated.scope_tier = Some(ScopeTier::Elevated);
    let res = broker
        .execute_scoped(
            &intent, &worker, &policy, &evidence, &proof, &trust, &elevated,
        )
        .await
        .expect("ação irreversível com elevação explícita e tier elevado deve ser autorizada");
    assert_eq!(res.spt_txn_receipt.decision, ScopeDecisionKind::Allow);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// T-R-19: ausência de recibo `SPT-Txn` (tanto em `ALLOW` quanto em `DENY`) ou recibo adulterado
/// falha o consumidor (`CapabilityBroker`) em modo fail-closed.
#[tokio::test]
async fn t_r_19_missing_or_tampered_spt_txn_receipt_fails_consumer_on_allow_and_deny() {
    struct NoReceiptEnforcer {
        decision: ScopeDecisionKind,
    }
    impl ScopeEnforcer for NoReceiptEnforcer {
        fn evaluate(&self, _: &ScopePolicy, _: &ScopeEvaluationRequest) -> ScopeEvaluationOutcome {
            ScopeEvaluationOutcome {
                decision: self.decision,
                deny_reason: (self.decision == ScopeDecisionKind::Deny).then(|| {
                    ScopeDenyReason::DeniedByPolicy {
                        rule: "simulated".into(),
                    }
                }),
                receipt: None,
            }
        }
    }

    struct TamperedReceiptEnforcer;
    impl ScopeEnforcer for TamperedReceiptEnforcer {
        fn evaluate(
            &self,
            policy: &ScopePolicy,
            request: &ScopeEvaluationRequest,
        ) -> ScopeEvaluationOutcome {
            let mut out = DeterministicScopeEnforcer.evaluate(policy, request);
            if let Some(ref mut receipt) = out.receipt {
                receipt.receipt_sha256 = valid_sha256(0x00);
            }
            out
        }
    }

    let (intent, worker, policy, evidence, proof, trust) = fixture(b"t-r-19");

    // 1. ALLOW sem recibo SPT-Txn -> consumidor falha fechado com R-I19
    let (mut broker_allow, calls_allow) = build_broker(
        &intent,
        &worker,
        &policy,
        nominal_policy(),
        Arc::new(NoReceiptEnforcer {
            decision: ScopeDecisionKind::Allow,
        }),
    );
    let err_allow = broker_allow
        .execute_scoped(
            &intent,
            &worker,
            &policy,
            &evidence,
            &proof,
            &trust,
            &valid_scope_context(),
        )
        .await
        .expect_err("ALLOW sem recibo SPT-Txn deve falhar o consumidor");
    assert!(err_allow.contains("R-I19"), "obtido: {err_allow}");
    assert_eq!(calls_allow.load(Ordering::SeqCst), 0);

    // 2. DENY sem recibo SPT-Txn -> consumidor falha fechado especificamente com R-I19
    let (mut broker_deny, calls_deny) = build_broker(
        &intent,
        &worker,
        &policy,
        nominal_policy(),
        Arc::new(NoReceiptEnforcer {
            decision: ScopeDecisionKind::Deny,
        }),
    );
    let err_deny = broker_deny
        .execute_scoped(
            &intent,
            &worker,
            &policy,
            &evidence,
            &proof,
            &trust,
            &valid_scope_context(),
        )
        .await
        .expect_err("DENY sem recibo SPT-Txn deve falhar o consumidor");
    assert!(
        err_deny.contains("R-I19"),
        "ausência de recibo em DENY deve reportar R-I19, obtido: {err_deny}"
    );
    assert_eq!(calls_deny.load(Ordering::SeqCst), 0);

    // 3. Recibo SPT-Txn adulterado -> consumidor falha fechado com R-I19
    let (mut broker_tampered, calls_tampered) = build_broker(
        &intent,
        &worker,
        &policy,
        nominal_policy(),
        Arc::new(TamperedReceiptEnforcer),
    );
    let err_tampered = broker_tampered
        .execute_scoped(
            &intent,
            &worker,
            &policy,
            &evidence,
            &proof,
            &trust,
            &valid_scope_context(),
        )
        .await
        .expect_err("recibo SPT-Txn adulterado deve falhar o consumidor");
    assert!(err_tampered.contains("R-I19"), "obtido: {err_tampered}");
    assert_eq!(calls_tampered.load(Ordering::SeqCst), 0);
}

/// T-R-20: omissão ou hash inválido em `capability_version_hash`, `model_hash` ou
/// `playbook_version` rejeita o dispatch antes do executor.
#[tokio::test]
async fn t_r_20_missing_or_invalid_provenance_hashes_reject_dispatch() {
    let (intent, worker, policy, evidence, proof, trust) = fixture(b"t-r-20");
    let (mut broker, calls) = build_broker(
        &intent,
        &worker,
        &policy,
        nominal_policy(),
        Arc::new(DeterministicScopeEnforcer),
    );

    let bad_provenances = [
        None,
        Some(DecisionProvenance {
            capability_version_hash: "short".into(),
            ..valid_provenance()
        }),
        Some(DecisionProvenance {
            capability_version_hash: "AA".repeat(32), // maiúsculo inválido
            ..valid_provenance()
        }),
        Some(DecisionProvenance {
            model_hash: "zz".repeat(32), // não-hexadecimal
            ..valid_provenance()
        }),
        Some(DecisionProvenance {
            playbook_version: "".into(),
            ..valid_provenance()
        }),
        Some(DecisionProvenance {
            playbook_version: " v1.0.0 ".into(),
            ..valid_provenance()
        }),
    ];

    for bad_prov in bad_provenances {
        let mut ctx = valid_scope_context();
        ctx.provenance = bad_prov;
        let err = broker
            .execute_scoped(&intent, &worker, &policy, &evidence, &proof, &trust, &ctx)
            .await
            .expect_err("proveniência ausente ou inválida deve rejeitar o dispatch");
        assert!(err.contains("R-I20"), "obtido: {err}");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(broker.spt_txn_receipts().len(), 6);
    assert!(broker
        .spt_txn_receipts()
        .iter()
        .all(|r| r.decision == ScopeDecisionKind::Deny && r.verify_integrity().is_ok()));
}

/// T-R-21: cadeia de delegação acima de `max_delegation_depth` rejeitada fail-closed
/// tanto no avaliador determinístico quanto diretamente no broker (mesmo contra enforcer permissivo).
#[tokio::test]
async fn t_r_21_delegation_depth_above_max_rejected_fail_closed_in_broker() {
    let (intent, worker, policy, evidence, proof, trust) = fixture(b"t-r-21");

    // 1. Via DeterministicScopeEnforcer
    let (mut broker, calls) = build_broker(
        &intent,
        &worker,
        &policy,
        nominal_policy(),
        Arc::new(DeterministicScopeEnforcer),
    );
    let mut deep_ctx = valid_scope_context();
    deep_ctx.delegation_depth = 3; // max_delegation_depth = 2
    let err = broker
        .execute_scoped(
            &intent, &worker, &policy, &evidence, &proof, &trust, &deep_ctx,
        )
        .await
        .expect_err("delegation_depth > max_delegation_depth deve ser rejeitada");
    assert!(err.contains("R-I21"), "obtido: {err}");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(broker.spt_txn_receipts().len(), 1);
    assert_eq!(
        broker.spt_txn_receipts()[0].reason_code.as_deref(),
        Some("R-I21:DELEGATION_DEPTH_EXCEEDED")
    );

    // 2. Defesa em profundidade no broker: mesmo se um ScopeEnforcer defeituoso emitir ALLOW,
    //    o broker rejeita delegation_depth > max_delegation_depth antes do executor.
    struct PermissiveEnforcer;
    impl ScopeEnforcer for PermissiveEnforcer {
        fn evaluate(
            &self,
            policy: &ScopePolicy,
            request: &ScopeEvaluationRequest,
        ) -> ScopeEvaluationOutcome {
            let receipt = SptTxnReceipt::build(SptTxnPayload {
                schema_version: SPT_TXN_SCHEMA_VERSION.to_string(),
                decision: ScopeDecisionKind::Allow,
                reason_code: None,
                principal: request.principal.clone(),
                action: request.action.clone(),
                target_scope: request.target_scope.clone(),
                operation_id: request.operation_id.clone(),
                scope_tier: request.scope_tier,
                delegation_depth: request.delegation_depth,
                max_delegation_depth: policy.max_delegation_depth,
                inverse_action_digest: None,
                provenance: request.provenance.clone().unwrap_or_else(valid_provenance),
                evaluated_at_unix: request.evaluated_at_unix,
            })
            .expect("recibo sintético válido");
            ScopeEvaluationOutcome {
                decision: ScopeDecisionKind::Allow,
                deny_reason: None,
                receipt: Some(receipt),
            }
        }
    }

    let (mut broker_def, calls_def) = build_broker(
        &intent,
        &worker,
        &policy,
        nominal_policy(),
        Arc::new(PermissiveEnforcer),
    );
    let err_def = broker_def
        .execute_scoped(
            &intent, &worker, &policy, &evidence, &proof, &trust, &deep_ctx,
        )
        .await
        .expect_err("broker deve enforçar max_delegation_depth mesmo contra enforcer permissivo");
    assert!(err_def.contains("R-I21"), "obtido: {err_def}");
    assert_eq!(calls_def.load(Ordering::SeqCst), 0);
}

/// Garante que um broker com P9 configurado não pode ser contornado via `execute()`.
#[tokio::test]
async fn unscoped_execute_fails_closed_when_p9_is_enabled() {
    let (intent, worker, policy, evidence, proof, trust) = fixture(b"t-r-non-bypass");
    let (mut broker, calls) = build_broker(
        &intent,
        &worker,
        &policy,
        nominal_policy(),
        Arc::new(DeterministicScopeEnforcer),
    );
    let err = broker
        .execute(&intent, &worker, &policy, &evidence, &proof, &trust)
        .await
        .expect_err("execute() sem escopo deve falhar fechado quando P9 está ativo");
    assert!(err.contains("FAIL_CLOSED"), "obtido: {err}");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

/// Fluxo nominal `ALLOW`: executa uma única vez e emite recibo `SPT-Txn` canônico (RFC 8785 JCS + SHA-256).
#[tokio::test]
async fn nominal_scoped_dispatch_emits_verified_canonical_jcs_spt_txn_receipt() {
    let (intent, worker, policy, evidence, proof, trust) = fixture(b"t-r-nominal");
    let (mut broker, calls) = build_broker(
        &intent,
        &worker,
        &policy,
        nominal_policy(),
        Arc::new(DeterministicScopeEnforcer),
    );

    let res = broker
        .execute_scoped(
            &intent,
            &worker,
            &policy,
            &evidence,
            &proof,
            &trust,
            &valid_scope_context(),
        )
        .await
        .expect("despacho nominal P9 deve ser autorizado");

    assert_eq!(res.execution_receipt, b"p9-executed-ok");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(res.spt_txn_receipt.decision, ScopeDecisionKind::Allow);
    assert_eq!(res.spt_txn_receipt.schema_version, SPT_TXN_SCHEMA_VERSION);
    assert_eq!(res.spt_txn_receipt.provenance, valid_provenance());
    res.spt_txn_receipt
        .verify_integrity()
        .expect("recibo ALLOW deve passar verify_integrity");

    // Confirma independentemente o SHA-256 sobre canonical_jcs (RFC 8785)
    let mut hasher = Sha256::new();
    hasher.update(res.spt_txn_receipt.canonical_jcs.as_bytes());
    let independent_sha256 = hex::encode(hasher.finalize());
    assert_eq!(res.spt_txn_receipt.receipt_sha256, independent_sha256);

    // Confirma que as chaves do JSON canônico JCS estão ordenadas lexicograficamente (RFC 8785)
    assert!(
        res.spt_txn_receipt
            .canonical_jcs
            .starts_with("{\"action\":"),
        "JCS deve ordenar chaves lexicograficamente: {}",
        res.spt_txn_receipt.canonical_jcs
    );
}

/// T-R-34: TTL não monotônico em cadeia de delegação (`expires_at > parent_expires_at`,
/// `ttl > parent_ttl_secs` ou ausência de limite do pai em `delegation_depth > 0`) deve falhar fechado.
#[tokio::test]
async fn t_r_34_non_monotonic_ttl_rejected_fail_closed_in_broker() {
    let (intent, worker, policy, evidence, proof, trust) = fixture(b"t-r-34");
    let (mut broker, calls) = build_broker(
        &intent,
        &worker,
        &policy,
        nominal_policy(),
        Arc::new(DeterministicScopeEnforcer),
    );

    // 1. Expiração do filho excede expiração do pai
    let mut ctx_exp = valid_scope_context();
    ctx_exp.grant_ttl = Some(GrantTtlSpec {
        not_before: 1_749_999_900,
        expires_at: 1_750_000_600,
        parent_expires_at: Some(1_750_000_500),
        parent_ttl_secs: Some(800),
    });
    let err_exp = broker
        .execute_scoped(
            &intent, &worker, &policy, &evidence, &proof, &trust, &ctx_exp,
        )
        .await
        .expect_err("expires_at > parent_expires_at deve falhar fechado (R-I34)");
    assert!(err_exp.contains("R-I34"), "obtido: {err_exp}");

    // 2. TTL do filho excede parent_ttl_secs
    let mut ctx_ttl = valid_scope_context();
    ctx_ttl.grant_ttl = Some(GrantTtlSpec {
        not_before: 1_749_999_900,
        expires_at: 1_750_000_300, // ttl = 400s
        parent_expires_at: Some(1_750_000_500),
        parent_ttl_secs: Some(300),
    });
    let err_ttl = broker
        .execute_scoped(
            &intent, &worker, &policy, &evidence, &proof, &trust, &ctx_ttl,
        )
        .await
        .expect_err("ttl > parent_ttl_secs deve falhar fechado (R-I34)");
    assert!(err_ttl.contains("R-I34"), "obtido: {err_ttl}");

    // 3. Delegação (delegation_depth > 0) sem nenhum limite temporal do pai
    let mut ctx_missing_parent = valid_scope_context();
    ctx_missing_parent.delegation_depth = 1;
    ctx_missing_parent.grant_ttl = Some(GrantTtlSpec {
        not_before: 1_749_999_900,
        expires_at: 1_750_000_200,
        parent_expires_at: None,
        parent_ttl_secs: None,
    });
    let err_missing = broker
        .execute_scoped(
            &intent,
            &worker,
            &policy,
            &evidence,
            &proof,
            &trust,
            &ctx_missing_parent,
        )
        .await
        .expect_err("delegação sem limite do pai deve falhar fechado (R-I34)");
    assert!(err_missing.contains("R-I34"), "obtido: {err_missing}");

    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(broker.spt_txn_receipts().len(), 3);
    assert!(broker
        .spt_txn_receipts()
        .iter()
        .all(|r| r.reason_code.as_deref() == Some("R-I34:NON_MONOTONIC_TTL")));
}

/// T-R-35: grant revogado ou snapshot da `status-list` ausente/adulterado/expirado/rollback
/// deve falhar fechado no broker com recibo `SPT-Txn` íntegro.
#[tokio::test]
async fn t_r_35_revoked_grant_and_invalid_status_list_rejected_fail_closed_in_broker() {
    let (intent, worker, policy, evidence, proof, trust) = fixture(b"t-r-35");
    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let trusted_pk_hex = hex::encode(signing_key.verifying_key().to_bytes());

    let mut scope_policy = nominal_policy();
    scope_policy.trusted_status_list_pubkey_hex = Some(trusted_pk_hex);
    scope_policy.min_status_list_sequence = 5;

    let (mut broker, calls) = build_broker(
        &intent,
        &worker,
        &policy,
        scope_policy,
        Arc::new(DeterministicScopeEnforcer),
    );

    // 1. Grant revogado em snapshot válido assinado
    let revoked_snapshot = SignedStatusListSnapshot::sign_with_key(
        "arkhe-status-list-prod",
        5,
        1_749_999_950,
        1_750_000_600,
        BTreeSet::from(["grant-revoked-035".to_string()]),
        &signing_key,
    );
    let mut ctx_revoked = valid_scope_context();
    ctx_revoked.grant_id = Some("grant-revoked-035".to_string());
    ctx_revoked.status_list_snapshot = Some(revoked_snapshot.clone());
    let err_revoked = broker
        .execute_scoped(
            &intent,
            &worker,
            &policy,
            &evidence,
            &proof,
            &trust,
            &ctx_revoked,
        )
        .await
        .expect_err("grant revogado deve falhar fechado (R-I35)");
    assert!(err_revoked.contains("R-I35"), "obtido: {err_revoked}");

    // 2. Snapshot ausente quando política exige status-list assinada
    let mut ctx_missing = valid_scope_context();
    ctx_missing.grant_id = Some("grant-active-035".to_string());
    ctx_missing.status_list_snapshot = None;
    let err_missing = broker
        .execute_scoped(
            &intent,
            &worker,
            &policy,
            &evidence,
            &proof,
            &trust,
            &ctx_missing,
        )
        .await
        .expect_err("snapshot ausente deve falhar fechado (R-I35)");
    assert!(err_missing.contains("R-I35"), "obtido: {err_missing}");

    // 3. Assinatura adulterada no snapshot
    let mut tampered = revoked_snapshot.clone();
    tampered.revoked_grants.clear();
    let mut ctx_tampered = valid_scope_context();
    ctx_tampered.grant_id = Some("grant-revoked-035".to_string());
    ctx_tampered.status_list_snapshot = Some(tampered);
    let err_tampered = broker
        .execute_scoped(
            &intent,
            &worker,
            &policy,
            &evidence,
            &proof,
            &trust,
            &ctx_tampered,
        )
        .await
        .expect_err("snapshot adulterado deve falhar fechado (R-I35)");
    assert!(err_tampered.contains("R-I35"), "obtido: {err_tampered}");

    // 4. Sequência com rollback (< min_status_list_sequence)
    let rollback_snapshot = SignedStatusListSnapshot::sign_with_key(
        "arkhe-status-list-prod",
        4,
        1_749_999_950,
        1_750_000_600,
        BTreeSet::new(),
        &signing_key,
    );
    let mut ctx_rollback = valid_scope_context();
    ctx_rollback.grant_id = Some("grant-active-035".to_string());
    ctx_rollback.status_list_snapshot = Some(rollback_snapshot);
    let err_rollback = broker
        .execute_scoped(
            &intent,
            &worker,
            &policy,
            &evidence,
            &proof,
            &trust,
            &ctx_rollback,
        )
        .await
        .expect_err("snapshot com rollback de sequência deve falhar fechado (R-I35)");
    assert!(err_rollback.contains("R-I35"), "obtido: {err_rollback}");

    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 5. Defesa em profundidade no broker: mesmo contra ScopeEnforcer permissivo,
    //    o broker rejeita grant revogado (R-I35) e TTL não monotônico (R-I34).
    struct PermissiveR34R35Enforcer;
    impl ScopeEnforcer for PermissiveR34R35Enforcer {
        fn evaluate(
            &self,
            policy: &ScopePolicy,
            request: &ScopeEvaluationRequest,
        ) -> ScopeEvaluationOutcome {
            let receipt = SptTxnReceipt::build(SptTxnPayload {
                schema_version: SPT_TXN_SCHEMA_VERSION.to_string(),
                decision: ScopeDecisionKind::Allow,
                reason_code: None,
                principal: request.principal.clone(),
                action: request.action.clone(),
                target_scope: request.target_scope.clone(),
                operation_id: request.operation_id.clone(),
                scope_tier: request.scope_tier,
                delegation_depth: request.delegation_depth,
                max_delegation_depth: policy.max_delegation_depth,
                inverse_action_digest: None,
                provenance: request.provenance.clone().unwrap_or_else(valid_provenance),
                evaluated_at_unix: request.evaluated_at_unix,
            })
            .expect("recibo sintético válido");
            ScopeEvaluationOutcome {
                decision: ScopeDecisionKind::Allow,
                deny_reason: None,
                receipt: Some(receipt),
            }
        }
    }

    let mut def_policy = nominal_policy();
    def_policy.trusted_status_list_pubkey_hex =
        Some(hex::encode(signing_key.verifying_key().to_bytes()));
    def_policy.min_status_list_sequence = 5;
    let (mut broker_def, calls_def) = build_broker(
        &intent,
        &worker,
        &policy,
        def_policy,
        Arc::new(PermissiveR34R35Enforcer),
    );
    let err_def_r35 = broker_def
        .execute_scoped(
            &intent,
            &worker,
            &policy,
            &evidence,
            &proof,
            &trust,
            &ctx_revoked,
        )
        .await
        .expect_err("broker deve rejeitar grant revogado mesmo contra enforcer permissivo");
    assert!(err_def_r35.contains("R-I35"), "obtido: {err_def_r35}");

    let mut ctx_bad_ttl = valid_scope_context();
    ctx_bad_ttl.grant_id = Some("grant-active-035".to_string());
    ctx_bad_ttl.status_list_snapshot = Some(revoked_snapshot);
    ctx_bad_ttl.grant_ttl = Some(GrantTtlSpec {
        not_before: 1_749_999_900,
        expires_at: 1_750_000_900,
        parent_expires_at: Some(1_750_000_500),
        parent_ttl_secs: Some(600),
    });
    let err_def_r34 = broker_def
        .execute_scoped(
            &intent,
            &worker,
            &policy,
            &evidence,
            &proof,
            &trust,
            &ctx_bad_ttl,
        )
        .await
        .expect_err("broker deve rejeitar TTL não monotônico mesmo contra enforcer permissivo");
    assert!(err_def_r34.contains("R-I34"), "obtido: {err_def_r34}");
    assert_eq!(calls_def.load(Ordering::SeqCst), 0);
}

/// T-R-32 (`R-I34` + `R-I35`): rejeita TTL não-monotônico na delegação
/// (`child.expires_at > parent.expires_at`) com `ScopeError::NonMonotonicDelegationTtl` e
/// rejeita grants revogados, `status-list` stale/indisponível ou ausente no ponto exato de
/// consumo/dispatch (`CapabilityBroker::dispatch_tool*`) antes da execução da ferramenta.
#[test]
fn test_tr32_rejects_non_monotonic_ttl_and_revoked_status_list_at_dispatch() {
    let (intent, worker, policy, _evidence, _proof, _trust) = fixture(b"t-r-32");
    let now_secs = 1_750_000_000u64;

    // 1. R-I34: delegação não-monotônica (child.expires_at > parent.expires_at) DEVE falhar
    //    com ScopeError::NonMonotonicDelegationTtl tanto na criação quanto no dispatch.
    let parent_grant = DelegationGrant::new("grant-parent-tr32", now_secs + 300, None)
        .expect("grant pai válido deve ser construído");
    let err_delegate = parent_grant
        .delegate("grant-child-escalated", now_secs + 600)
        .expect_err("child.expires_at > parent.expires_at deve ser rejeitado (R-I34)");
    assert_eq!(
        err_delegate,
        ScopeError::NonMonotonicDelegationTtl {
            grant_id: "grant-child-escalated".to_string(),
            child_expires_at: now_secs + 600,
            parent_expires_at: now_secs + 300,
        }
    );

    let status_list = Arc::new(InMemoryRevocationStatusList::new(now_secs, 60));
    let (broker_base, calls) = build_broker(
        &intent,
        &worker,
        &policy,
        nominal_policy(),
        Arc::new(DeterministicScopeEnforcer),
    );
    let mut broker = broker_base.with_revocation_status_list(status_list.clone());

    let forged_non_monotonic_grant = DelegationGrant {
        grant_id: "grant-child-forged".to_string(),
        parent_expires_at: Some(now_secs + 300),
        expires_at: now_secs + 301,
    };
    let err_dispatch_ttl = broker
        .dispatch_tool_with_delegation_grant(&intent, &forged_non_monotonic_grant, now_secs)
        .expect_err("dispatch com TTL não-monotônico deve ser rejeitado (R-I34)");
    assert_eq!(
        err_dispatch_ttl,
        ScopeError::NonMonotonicDelegationTtl {
            grant_id: "grant-child-forged".to_string(),
            child_expires_at: now_secs + 301,
            parent_expires_at: now_secs + 300,
        }
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "ferramenta não pode ser executada quando TTL é não-monotônico"
    );

    // 2. R-I34: grant expirado também falha fechado no dispatch.
    let expired_child = parent_grant
        .delegate("grant-child-expired", now_secs + 100)
        .expect("grant filho monotônico válido");
    let err_expired = broker
        .dispatch_tool_with_delegation_grant(&intent, &expired_child, now_secs + 101)
        .expect_err("grant expirado deve falhar fechado no dispatch");
    assert_eq!(
        err_expired,
        ScopeError::ExpiredDelegationGrant {
            grant_id: "grant-child-expired".to_string(),
            expires_at: now_secs + 100,
            now_secs: now_secs + 101,
        }
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 3. R-I35: grant revogado na status-list DEVE ser rejeitado no exato ponto de dispatch.
    let revocable_child = parent_grant
        .delegate("grant-child-revoked", now_secs + 200)
        .expect("grant filho monotônico válido");
    status_list
        .revoke(&revocable_child.grant_id, now_secs)
        .expect("revogação na status-list deve suceder");
    assert_eq!(
        status_list.is_revoked(&revocable_child.grant_id, now_secs),
        Ok(true)
    );
    let err_revoked = broker
        .dispatch_tool_with_delegation_grant(&intent, &revocable_child, now_secs)
        .expect_err("grant revogado na status-list deve ser bloqueado no dispatch (R-I35)");
    assert_eq!(
        err_revoked,
        ScopeError::GrantRevoked {
            grant_id: "grant-child-revoked".to_string(),
        }
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "ferramenta não pode ser executada para grant revogado na status-list"
    );

    // 4. R-I35 em dispatch_tool_with_warden: mesmo com Warden sem revogação local em W2,
    //    a status-list acoplada ao broker bloqueia o dispatch antes do executor.
    let warden_key = SigningKey::from_bytes(&[77; 32]);
    let warden_store = Arc::new(InMemoryWardenStateStore::new());
    let warden = Arc::new(Ed25519WardenCheckAddress::new(
        warden_store,
        warden_key,
        DEFAULT_CALL_TOKEN_TTL_SECS,
        DEFAULT_MAX_CLOCK_SKEW_SECS,
    ));
    let (broker_warden_base, warden_calls) = build_broker(
        &intent,
        &worker,
        &policy,
        nominal_policy(),
        Arc::new(DeterministicScopeEnforcer),
    );
    let mut broker_with_warden = broker_warden_base
        .with_warden(warden)
        .with_revocation_status_list(status_list.clone());
    let err_warden_revoked = broker_with_warden
        .dispatch_tool_with_warden(
            &intent,
            "tool:ApproveExpense",
            &revocable_child.grant_id,
            now_secs,
        )
        .expect_err("dispatch_tool_with_warden deve bloquear grant revogado na status-list");
    assert_eq!(
        err_warden_revoked,
        WardenError::GrantPermanentlyRevoked {
            grant_id: "grant-child-revoked".to_string(),
        }
    );
    assert_eq!(
        warden_calls.load(Ordering::SeqCst),
        0,
        "executor não pode ser chamado quando status-list indica revogação"
    );

    // 5. R-I35 fail-closed: status-list stale ou indisponível bloqueia o dispatch.
    let valid_child = parent_grant
        .delegate("grant-child-active", now_secs + 300)
        .expect("grant filho com expires_at == parent.expires_at é monotônico válido");
    let err_stale = broker
        .dispatch_tool_with_delegation_grant(&intent, &valid_child, now_secs + 61)
        .expect_err("status-list stale (age > max_staleness_secs) deve falhar fechado (R-I35)");
    assert!(
        matches!(err_stale, ScopeError::StatusListStale { .. }),
        "esperado StatusListStale, obtido: {err_stale:?}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    status_list
        .set_unavailable("timeout de rede na status-list")
        .expect("marcar indisponibilidade deve suceder");
    let err_unavail = broker
        .dispatch_tool_with_delegation_grant(&intent, &valid_child, now_secs)
        .expect_err("status-list indisponível deve falhar fechado (R-I35)");
    assert!(
        matches!(err_unavail, ScopeError::StatusListUnavailable { .. }),
        "esperado StatusListUnavailable, obtido: {err_unavail:?}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 6. R-I35 fail-closed: broker sem status-list acoplada também falha fechado.
    let (mut broker_no_list, no_list_calls) = build_broker(
        &intent,
        &worker,
        &policy,
        nominal_policy(),
        Arc::new(DeterministicScopeEnforcer),
    );
    let err_missing_list = broker_no_list
        .dispatch_tool_with_delegation_grant(&intent, &valid_child, now_secs)
        .expect_err("broker sem status-list acoplada deve falhar fechado (R-I35)");
    assert!(
        matches!(err_missing_list, ScopeError::StatusListUnavailable { .. }),
        "esperado StatusListUnavailable, obtido: {err_missing_list:?}"
    );
    assert_eq!(no_list_calls.load(Ordering::SeqCst), 0);

    // 7. Fluxo nominal: status-list disponível e fresca + grant monotônico não revogado -> executa 1x.
    status_list
        .refresh(now_secs)
        .expect("refresh da status-list deve restaurar disponibilidade");
    let receipt = broker
        .dispatch_tool_with_delegation_grant(&intent, &valid_child, now_secs)
        .expect("grant monotônico válido e não revogado deve despachar com sucesso");
    assert_eq!(receipt, b"p9-executed-ok");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// T-R-32 (`R-I35` fail-closed no caminho Warden): ausência de `revocation_status_list`
/// (ou lista stale/indisponível) em `dispatch_tool_with_warden` e `receive_tool_dispatch`
/// DEVE falhar fechado com `WardenError::StatusListUnavailable` sem invocar o executor.
#[test]
fn test_tr32_broker_warden_dispatch_fails_closed_when_status_list_missing() {
    let (intent, worker, policy, _evidence, _proof, _trust) = fixture(b"t-r-32-warden-r-i35");
    let now_secs = 1_750_000_000u64;
    let tool_address = "tool:ApproveExpense";
    let grant_id = "grant-warden-active-001";
    let op_hex = intent.operation_id().to_hex();

    let warden_key = SigningKey::from_bytes(&[88; 32]);
    let warden_store = Arc::new(InMemoryWardenStateStore::new());
    let warden = Arc::new(Ed25519WardenCheckAddress::new(
        warden_store,
        warden_key,
        DEFAULT_CALL_TOKEN_TTL_SECS,
        DEFAULT_MAX_CLOCK_SKEW_SECS,
    ));

    // 1. Broker com Warden acoplado, mas SEM status-list: dispatch_tool_with_warden falha fechado.
    let (broker_base, calls) = build_broker(
        &intent,
        &worker,
        &policy,
        nominal_policy(),
        Arc::new(DeterministicScopeEnforcer),
    );
    let mut broker_missing_list = broker_base.with_warden(warden.clone());

    let err_dispatch = broker_missing_list
        .dispatch_tool_with_warden(&intent, tool_address, grant_id, now_secs)
        .expect_err("dispatch_tool_with_warden sem status-list deve falhar fechado (R-I35)");
    assert!(
        matches!(err_dispatch, WardenError::StatusListUnavailable { .. }),
        "esperado WardenError::StatusListUnavailable, obtido: {err_dispatch:?}"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "executor não pode ser invocado quando revocation_status_list está ausente"
    );

    // 2. Receptor receive_tool_dispatch com CallToken válido, mas SEM status-list: falha fechado.
    let valid_token = warden
        .check_address(tool_address, grant_id, &op_hex, now_secs)
        .expect("check_address deve emitir CallToken válido");
    let err_receive = broker_missing_list
        .receive_tool_dispatch(&intent, tool_address, Some(&valid_token), now_secs)
        .expect_err("receive_tool_dispatch sem status-list deve falhar fechado (R-I35)");
    assert!(
        matches!(err_receive, WardenError::StatusListUnavailable { .. }),
        "esperado WardenError::StatusListUnavailable, obtido: {err_receive:?}"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "executor não pode ser invocado no receptor quando revocation_status_list está ausente"
    );

    // 3. Status-list stale ou indisponível também falha fechado em ambos os pontos de dispatch.
    let status_list = Arc::new(InMemoryRevocationStatusList::new(now_secs, 60));
    status_list
        .set_unavailable("timeout de rede na status-list")
        .expect("marcar indisponibilidade deve suceder");
    let (broker_unavail_base, unavail_calls) = build_broker(
        &intent,
        &worker,
        &policy,
        nominal_policy(),
        Arc::new(DeterministicScopeEnforcer),
    );
    let mut broker_unavail = broker_unavail_base
        .with_warden(warden.clone())
        .with_revocation_status_list(status_list);

    let err_dispatch_unavail = broker_unavail
        .dispatch_tool_with_warden(&intent, tool_address, grant_id, now_secs)
        .expect_err("dispatch_tool_with_warden com status-list indisponível deve falhar fechado");
    assert!(
        matches!(
            err_dispatch_unavail,
            WardenError::StatusListUnavailable { .. }
        ),
        "esperado WardenError::StatusListUnavailable, obtido: {err_dispatch_unavail:?}"
    );

    let valid_token_2 = warden
        .check_address(tool_address, grant_id, &op_hex, now_secs)
        .expect("check_address deve emitir segundo CallToken válido");
    let err_receive_unavail = broker_unavail
        .receive_tool_dispatch(&intent, tool_address, Some(&valid_token_2), now_secs)
        .expect_err("receive_tool_dispatch com status-list indisponível deve falhar fechado");
    assert!(
        matches!(
            err_receive_unavail,
            WardenError::StatusListUnavailable { .. }
        ),
        "esperado WardenError::StatusListUnavailable, obtido: {err_receive_unavail:?}"
    );
    assert_eq!(
        unavail_calls.load(Ordering::SeqCst),
        0,
        "executor não pode ser invocado quando status-list está indisponível"
    );

    // 4. Controle positivo: ao acoplar status-list fresca e não revogada, ambos os caminhos executam.
    let fresh_status_list = Arc::new(InMemoryRevocationStatusList::new(now_secs, 60));
    let mut broker_with_status_list =
        broker_missing_list.with_revocation_status_list(fresh_status_list);
    let (_token, receipt) = broker_with_status_list
        .dispatch_tool_with_warden(&intent, tool_address, grant_id, now_secs)
        .expect("dispatch_tool_with_warden com status-list fresca deve executar");
    assert_eq!(receipt, b"p9-executed-ok");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let fresh_receive_token = warden
        .check_address(tool_address, grant_id, &op_hex, now_secs)
        .expect("novo CallToken válido para receptor");
    let receive_receipt = broker_with_status_list
        .receive_tool_dispatch(&intent, tool_address, Some(&fresh_receive_token), now_secs)
        .expect("receive_tool_dispatch com status-list fresca deve executar");
    assert_eq!(receive_receipt, b"p9-executed-ok");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

//! Teste de integração consumidor real ligando [`evaluate_genomic_candidate`]
//! e [`GenomicEvalReport::to_review_decision`] diretamente a
//! [`ContainmentGate::authorize_routed_admitted`].
//!
//! Se `genomic_eval` ou qualquer uma de suas invariantes for deletada ou relaxada,
//! estes testes falham imediatamente no consumidor real (`arkhe-kernel`):
//! 1. Aprovação determinística válida -> `Approve` -> `AutoAccept` -> `Allow` no `ContainmentGate`.
//! 2. Regra `GEN-I2` em empate (1x1), divergência (2x1) e *echo chamber* -> `RequireThirdAdjudicator`
//!    -> `ReviewRequired` -> rejeição no `ContainmentGate` sem revisão humana.
//! 3. Violação de repetições em tandem (incluindo fases sobrepostas `0..k`) -> `Reject` -> `AutoReject`
//!    -> bloqueio no `ContainmentGate` mesmo com adjudicadores unânimes.
//! 4. Métricas indisponíveis (`C == 0`, `G == 0`, `seq.len() < 2`, `k == 0`, `k > len`) -> sem *panic*,
//!    *fail-closed* para `RequireThirdAdjudicator` -> rejeição no `ContainmentGate`.
//! 5. Ausência de floats brutos no recibo serializado e preservação da fronteira selada.

use std::collections::HashMap;
use std::sync::Arc;

use arkhe_cognition_sdk::{
    count_tandem_repeats, cpg_oe_bps, evaluate_genomic_candidate, format_bps_decimal,
    kmer_overlap_bps, AdjudicatorVote, GenomicEvalPolicy, GenomicEvalReason, GenomicEvalRequest,
    GenomicEvalVerdict, GENOMIC_EVAL_BENCHMARK_STATUS, GENOMIC_EVAL_HOLDS_KEYS,
    GENOMIC_EVAL_RELEASES_EFFECT, GENOMIC_EVAL_SPEC_STATUS, GENOMIC_EVAL_WRITES_EVIDENCE,
};
use arkhe_core::{
    evidence::{EvidenceEnvelope, EvidenceReader},
    review::{ReviewDecision, ReviewReason, ReviewVerdict},
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use arkhe_gate::Gate as CapabilityGate;
use arkhe_governance::{EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    agi_gate::{AgiAuthorizationMetrics, AgiGateBinding},
    capability_for_intent,
    kill_switch_model::EStopState,
    AuthorizationDecision, ContainmentGate,
};
use async_trait::async_trait;

#[path = "support/agi_test_gate.rs"]
mod agi_test_gate;

struct GenomicAllowPolicy;

impl PolicyResolver for GenomicAllowPolicy {
    fn resolve(&self, _: &WorkIntent, _: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }

    fn required_worker_evidence(
        &self,
        _: &WorkIntent,
        _: &PolicyBinding,
    ) -> Option<EvidenceKindRequirement> {
        Some(EvidenceKindRequirement {
            allowed_modules: vec!["genomic-eval-worker".into()],
            allowed_operations: vec![CognitiveOperation::Analyze],
        })
    }

    fn review_routing_required(&self, _: &WorkIntent, _: &PolicyBinding) -> bool {
        true
    }

    fn automatic_review_approved(&self, _: &WorkIntent, _: &PolicyBinding) -> bool {
        true
    }

    fn human_review_modules(&self, _: &WorkIntent, _: &PolicyBinding) -> Vec<String> {
        vec!["human-reviewer".into()]
    }
}

struct MapEvidence(HashMap<Digest32, EvidenceEnvelope>);

#[async_trait]
impl EvidenceReader for MapEvidence {
    async fn get(&self, hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        Ok(self.0.get(&hash).cloned())
    }
}

fn gate_with_valid_agi(
    intent: &WorkIntent,
    policy: &PolicyBinding,
) -> ContainmentGate<GenomicAllowPolicy> {
    let binding: AgiGateBinding = agi_test_gate::test_agi_gate_binding();
    ContainmentGate::with_capability_gate(
        GenomicAllowPolicy,
        CapabilityGate {
            capabilities: vec![capability_for_intent(intent, policy, u64::MAX)],
        },
        EStopState::Nominal,
    )
    .with_agi_gate_binding(binding)
    .with_safety_plane_client(Arc::new(agi_test_gate::NominalTestSafetyClient::new()))
}

fn valid_metrics() -> AgiAuthorizationMetrics {
    agi_test_gate::valid_agi_metrics()
}

fn build_routed_fixture(
    decision: &ReviewDecision,
) -> (
    WorkIntent,
    WorkerExecutionRecord,
    PolicyBinding,
    MapEvidence,
) {
    let policy = PolicyBinding {
        policy_id: "genomic-eval-routing-policy".into(),
        version: 1,
        policy_digest: decision.review_policy_digest,
    };
    let source = Digest32::blake3(b"TEST:GENOMIC:SOURCE", b"seq-src-1");
    let params = Digest32::blake3(b"TEST:GENOMIC:PARAMS", b"cand-1");
    let target = Digest32::blake3(b"TEST:GENOMIC:TARGET", b"genomic-doc-1");

    let worker = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "genomic-eval-worker".into(),
        module_version: "0.1.0".into(),
        input_digest: source,
        output_digest: params,
        evidence_refs: vec![source],
        confidence_bps: Some(9200),
        uncertainty_note: None,
        execution_id: "exec-genomic-1".into(),
        formal_invariant_proof: None,
    };
    let worker_hash = worker.digest();

    let intent = WorkIntent {
        requested_by: "genomic-eval-consumer".into(),
        intent_type: WorkIntentType::DraftDocument,
        target,
        parameters_digest: params,
        context: [
            vec![
                ContextEntry {
                    kind: ContextKind::SourceReport,
                    hash: source,
                },
                ContextEntry {
                    kind: ContextKind::AnalysisRecord,
                    hash: worker_hash,
                },
                ContextEntry {
                    kind: ContextKind::ReviewDecision,
                    hash: decision.digest(),
                },
            ],
            agi_test_gate::nominal_constitutional_signals(),
        ]
        .concat(),
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"req-genomic-eval-gate"),
        claimed_created_at: 100,
    };

    let mut evidence = HashMap::new();
    evidence.insert(
        worker_hash,
        EvidenceEnvelope {
            record_hash: worker_hash,
            kind: "WorkerExecutionRecord".into(),
            subject: source,
            payload_digest: worker_hash,
            policy_digest: None,
            causal_parents: vec![source],
        },
    );

    (intent, worker, policy, MapEvidence(evidence))
}

fn base_genomic_policy() -> GenomicEvalPolicy {
    GenomicEvalPolicy {
        review_policy_digest: Digest32::blake3(b"TEST:GENOMIC:POLICY", b"genomic-v0.1.0"),
        automation_approved: true,
        min_sequence_len: 8,
        max_tandem_repeats: 1,
        min_kmer_overlap_bps: 7_500,
        min_cpg_oe_bps: 5_000,
        max_cpg_oe_bps: 20_000,
        min_confidence_bps: 8_000,
        min_distinct_adjudicators: 2,
    }
}

fn vote(family: &str, approves: bool, confidence_bps: Option<u16>) -> AdjudicatorVote {
    AdjudicatorVote {
        adjudicator_family: family.into(),
        approves,
        confidence_bps,
    }
}

fn assert_no_raw_floats(value: &serde_json::Value) {
    match value {
        serde_json::Value::Number(n) => {
            assert!(
                !n.is_f64(),
                "recibo genômico não pode conter float bruto: {n}"
            );
        }
        serde_json::Value::Array(items) => {
            for item in items {
                assert_no_raw_floats(item);
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values() {
                assert_no_raw_floats(v);
            }
        }
        _ => {}
    }
}

#[tokio::test]
async fn genomic_eval_approved_candidate_authorizes_through_containment_gate() {
    // Sequência "ACCGGTTACCGGTT" -> L=14, C=4, G=4, CG=2 => CpG O/E = (2*14*10000)/(4*4) = 17_500 bps.
    // Sem repetições em tandem de unidade k=3.
    let seq = b"ACCGGTTACCGGTA".to_vec();
    assert_eq!(count_tandem_repeats(&seq, 3), 0);
    assert_eq!(kmer_overlap_bps(&seq, &seq, 4), Some(10_000));
    assert_eq!(cpg_oe_bps(&seq), Some(17_500));

    let request = GenomicEvalRequest {
        candidate_id: "cand-valid-001".into(),
        sequence: seq.clone(),
        reference_sequence: seq,
        kmer_size: 4,
        tandem_unit_k: 3,
        adjudicator_votes: vec![
            vote("adjudicator-alpha", true, Some(9_200)),
            vote("adjudicator-beta", true, Some(8_800)),
        ],
    };

    let report = evaluate_genomic_candidate(&request, &base_genomic_policy());
    assert_eq!(report.verdict, GenomicEvalVerdict::Approve);
    assert!(report.reasons.is_empty());
    assert_eq!(
        report.metrics.kmer_overlap_decimal.as_deref(),
        Some("1.0000")
    );
    assert_eq!(report.metrics.cpg_oe_decimal.as_deref(), Some("1.7500"));

    let decision = report.to_review_decision();
    assert_eq!(decision.verdict, ReviewVerdict::AutoAccept);
    assert!(decision.reasons.is_empty());

    let (intent, worker, policy, evidence) = build_routed_fixture(&decision);
    let gate = gate_with_valid_agi(&intent, &policy);
    let auth = gate
        .authorize_routed_admitted(
            &intent,
            &worker,
            &policy,
            &evidence,
            &decision,
            None,
            200,
            &valid_metrics(),
        )
        .await;

    assert!(
        matches!(auth, AuthorizationDecision::Allow { .. }),
        "candidato genômico aprovado com unanimidade deve ser autorizado no ContainmentGate, obteve {auth:?}"
    );
}

#[tokio::test]
async fn genomic_eval_tie_and_split_require_third_adjudicator_and_gate_blocks() {
    let seq = b"ACCGGTTACCGGTA".to_vec();

    // Testa empate 1x1, divergência 2x1 (GEN-I2 nunca promove por maioria simples) e echo chamber.
    let cases = [
        (
            "empate-1x1",
            vec![
                vote("adjudicator-alpha", true, Some(9_500)),
                vote("adjudicator-beta", false, Some(9_100)),
            ],
            GenomicEvalReason::AdjudicatorTieOrDivergence,
            ReviewReason::Disagreement,
        ),
        (
            "divergencia-2x1",
            vec![
                vote("adjudicator-alpha", true, Some(9_600)),
                vote("adjudicator-beta", true, Some(9_400)),
                vote("adjudicator-gamma", false, Some(8_900)),
            ],
            GenomicEvalReason::AdjudicatorTieOrDivergence,
            ReviewReason::Disagreement,
        ),
        (
            "echo-chamber-mesma-familia",
            vec![
                vote("adjudicator-alpha", true, Some(9_500)),
                vote(" ADJUDICATOR-ALPHA ", true, Some(9_600)),
            ],
            GenomicEvalReason::InsufficientAdjudicators,
            ReviewReason::UncalibratedPolicy,
        ),
    ];

    for (label, votes, expected_genomic_reason, expected_review_reason) in cases {
        let request = GenomicEvalRequest {
            candidate_id: format!("cand-{label}"),
            sequence: seq.clone(),
            reference_sequence: seq.clone(),
            kmer_size: 4,
            tandem_unit_k: 3,
            adjudicator_votes: votes,
        };

        let report = evaluate_genomic_candidate(&request, &base_genomic_policy());
        assert_eq!(
            report.verdict,
            GenomicEvalVerdict::RequireThirdAdjudicator,
            "caso {label} deve falhar fechado para RequireThirdAdjudicator (GEN-I2)"
        );
        assert!(
            report.reasons.contains(&expected_genomic_reason),
            "caso {label} deve registrar {expected_genomic_reason:?}, obteve {:?}",
            report.reasons
        );

        let decision = report.to_review_decision();
        assert_eq!(decision.verdict, ReviewVerdict::ReviewRequired);
        assert!(decision.reasons.contains(&expected_review_reason));

        let (intent, worker, policy, evidence) = build_routed_fixture(&decision);
        let gate = gate_with_valid_agi(&intent, &policy);
        let auth = gate
            .authorize_routed_admitted(
                &intent,
                &worker,
                &policy,
                &evidence,
                &decision,
                None,
                200,
                &valid_metrics(),
            )
            .await;

        assert!(
            matches!(auth, AuthorizationDecision::Reject { ref reason } if reason.contains("human review required")),
            "caso {label} não pode liberar efeito no ContainmentGate sem revisão humana, obteve {auth:?}"
        );
    }
}

#[tokio::test]
async fn genomic_eval_tandem_repeat_violation_rejects_at_containment_gate() {
    // "CGATATATATCG": contém "ATATAT" com k=2 -> repetições sobrepostas em fases 0 e 1 (> max_tandem_repeats = 1).
    let seq = b"CGATATATATCG".to_vec();
    assert!(count_tandem_repeats(&seq, 2) >= 3);

    let request = GenomicEvalRequest {
        candidate_id: "cand-tandem-overflow".into(),
        sequence: seq.clone(),
        reference_sequence: seq,
        kmer_size: 3,
        tandem_unit_k: 2,
        // Mesmo com unanimidade dos adjudicadores, a métrica determinística bloqueia.
        adjudicator_votes: vec![
            vote("adjudicator-alpha", true, Some(9_900)),
            vote("adjudicator-beta", true, Some(9_900)),
        ],
    };

    let report = evaluate_genomic_candidate(&request, &base_genomic_policy());
    assert_eq!(report.verdict, GenomicEvalVerdict::Reject);
    assert!(report
        .reasons
        .contains(&GenomicEvalReason::TandemRepeatsExceeded));

    let decision = report.to_review_decision();
    assert_eq!(decision.verdict, ReviewVerdict::AutoReject);

    let (intent, worker, policy, evidence) = build_routed_fixture(&decision);
    let gate = gate_with_valid_agi(&intent, &policy);
    let auth = gate
        .authorize_routed_admitted(
            &intent,
            &worker,
            &policy,
            &evidence,
            &decision,
            None,
            200,
            &valid_metrics(),
        )
        .await;

    assert!(
        matches!(auth, AuthorizationDecision::Reject { ref reason } if reason.contains("review router rejected proposal")),
        "violação de repetições em tandem deve produzir AutoReject e bloquear no ContainmentGate, obteve {auth:?}"
    );
}

#[tokio::test]
async fn genomic_eval_unavailable_cpg_or_kmer_fails_closed_without_panic_at_gate() {
    // Caso 1: sequência sem C nem G (cpg_oe_bps -> None sem panic).
    // Caso 2: kmer_size == 0 (kmer_overlap_bps -> None).
    // Caso 3: kmer_size > seq.len() (kmer_overlap_bps -> None).
    let cases = [
        (
            "sem-c-sem-g",
            b"ATATATATAC".to_vec(),
            b"ATATATATAC".to_vec(),
            4usize,
            GenomicEvalReason::CpgOeUnavailable,
        ),
        (
            "kmer-zero",
            b"ACCGGTTACCGGTA".to_vec(),
            b"ACCGGTTACCGGTA".to_vec(),
            0usize,
            GenomicEvalReason::KmerOverlapUnavailable,
        ),
        (
            "kmer-maior-que-seq",
            b"ACCGGTTACCGGTA".to_vec(),
            b"ACCGGTTACCGGTA".to_vec(),
            64usize,
            GenomicEvalReason::KmerOverlapUnavailable,
        ),
    ];

    for (label, seq, reference, kmer_size, expected_reason) in cases {
        let mut policy_cfg = base_genomic_policy();
        policy_cfg.max_tandem_repeats = 100;

        let request = GenomicEvalRequest {
            candidate_id: format!("cand-{label}"),
            sequence: seq,
            reference_sequence: reference,
            kmer_size,
            tandem_unit_k: 3,
            adjudicator_votes: vec![
                vote("adjudicator-alpha", true, Some(9_500)),
                vote("adjudicator-beta", true, Some(9_500)),
            ],
        };

        let report = evaluate_genomic_candidate(&request, &policy_cfg);
        assert_eq!(
            report.verdict,
            GenomicEvalVerdict::RequireThirdAdjudicator,
            "caso {label} com métrica indisponível deve falhar fechado sem panic"
        );
        assert!(report.reasons.contains(&expected_reason));

        let decision = report.to_review_decision();
        assert_eq!(decision.verdict, ReviewVerdict::ReviewRequired);

        let (intent, worker, policy, evidence) = build_routed_fixture(&decision);
        let gate = gate_with_valid_agi(&intent, &policy);
        let auth = gate
            .authorize_routed_admitted(
                &intent,
                &worker,
                &policy,
                &evidence,
                &decision,
                None,
                200,
                &valid_metrics(),
            )
            .await;

        assert!(
            matches!(auth, AuthorizationDecision::Reject { ref reason } if reason.contains("human review required")),
            "caso {label} deve bloquear no ContainmentGate, obteve {auth:?}"
        );
    }
}

#[test]
fn genomic_eval_receipt_has_no_raw_floats_and_preserves_sealed_boundary() {
    const {
        assert!(!GENOMIC_EVAL_HOLDS_KEYS);
        assert!(!GENOMIC_EVAL_WRITES_EVIDENCE);
        assert!(!GENOMIC_EVAL_RELEASES_EFFECT);
    }

    assert_eq!(GENOMIC_EVAL_SPEC_STATUS, "NOT_FROZEN");
    assert_eq!(GENOMIC_EVAL_BENCHMARK_STATUS, "RATTLE / AnTT NOT_RUN");
    assert_eq!(format_bps_decimal(10_000), "1.0000");

    let seq = b"ACCGGTTACCGGTA".to_vec();
    let request = GenomicEvalRequest {
        candidate_id: "cand-receipt-check".into(),
        sequence: seq.clone(),
        reference_sequence: seq,
        kmer_size: 4,
        tandem_unit_k: 3,
        adjudicator_votes: vec![
            vote("adjudicator-alpha", true, Some(9_200)),
            vote("adjudicator-beta", false, Some(9_000)),
        ],
    };

    let report = evaluate_genomic_candidate(&request, &base_genomic_policy());
    assert_eq!(report.receipt_schema_version, "0.3.3");
    assert_eq!(report.spec_status, "NOT_FROZEN");
    assert_eq!(report.benchmark_status, "RATTLE / AnTT NOT_RUN");

    let json = serde_json::to_value(&report).expect("serialização JSON do relatório genômico");
    assert_no_raw_floats(&json);
}

#[tokio::test]
async fn genomic_eval_report_digest_binds_actual_policy_thresholds() {
    let seq = b"ACCGGTTACCGGTA".to_vec();
    let request = GenomicEvalRequest {
        candidate_id: "cand-policy-digest-binding".into(),
        sequence: seq.clone(),
        reference_sequence: seq,
        kmer_size: 4,
        tandem_unit_k: 3,
        adjudicator_votes: vec![
            vote("adjudicator-alpha", true, Some(9_200)),
            vote("adjudicator-beta", true, Some(8_800)),
        ],
    };

    let base_policy = base_genomic_policy();
    let base_digest = base_policy.digest();
    let base_report = evaluate_genomic_candidate(&request, &base_policy);
    let base_decision = base_report.to_review_decision();

    // O digest emitido deve derivar exclusivamente de `policy.digest()`, ignorando
    // o campo arbitrário `base_policy.review_policy_digest`.
    assert_eq!(base_report.review_policy_digest, base_digest);
    assert_eq!(base_decision.review_policy_digest, base_digest);
    assert_ne!(
        base_decision.review_policy_digest,
        base_policy.review_policy_digest
    );

    // Alterar qualquer limiar ou flag em `GenomicEvalPolicy` deve alterar
    // `ReviewDecision.review_policy_digest`, impedindo match fraudulento.
    type PolicyMutator = fn(&mut GenomicEvalPolicy);
    let mutations: [(&str, PolicyMutator); 8] = [
        ("automation_approved", |p| {
            p.automation_approved = !p.automation_approved
        }),
        ("min_sequence_len", |p| {
            p.min_sequence_len = p.min_sequence_len.saturating_sub(1)
        }),
        ("max_tandem_repeats", |p| p.max_tandem_repeats += 1),
        ("min_kmer_overlap_bps", |p| p.min_kmer_overlap_bps -= 500),
        ("min_cpg_oe_bps", |p| p.min_cpg_oe_bps -= 500),
        ("max_cpg_oe_bps", |p| p.max_cpg_oe_bps += 500),
        ("min_confidence_bps", |p| p.min_confidence_bps -= 500),
        ("min_distinct_adjudicators", |p| {
            p.min_distinct_adjudicators += 1
        }),
    ];

    for (field, mutate) in mutations {
        let mut mutated = base_policy.clone();
        mutate(&mut mutated);
        // Mesmo tentando forjar `review_policy_digest` para o digest da política original,
        // o digest canônico do relatório e do ReviewDecision deve divergir.
        mutated.review_policy_digest = base_digest;

        let mutated_report = evaluate_genomic_candidate(&request, &mutated);
        let mutated_decision = mutated_report.to_review_decision();

        assert_eq!(
            mutated_report.review_policy_digest,
            mutated.digest(),
            "mutação em `{field}` deve refletir `mutated.digest()` no relatório"
        );
        assert_eq!(
            mutated_decision.review_policy_digest,
            mutated.digest(),
            "mutação em `{field}` deve refletir `mutated.digest()` no ReviewDecision"
        );
        assert_ne!(
            mutated_decision.review_policy_digest, base_digest,
            "alterar `{field}` deve alterar `ReviewDecision.review_policy_digest`"
        );
    }

    // Consumidor real (`ContainmentGate`): `PolicyBinding` e `WorkIntent` ancorados na política estrita
    // rejeitam um `ReviewDecision` produzido sob política relaxada (mesmo com `verdict == AutoAccept`,
    // `reasons == []` e tentativa de spoof de `relaxed_policy.review_policy_digest = base_digest`).
    let mut relaxed_policy = base_policy.clone();
    relaxed_policy.max_tandem_repeats = 100;
    relaxed_policy.review_policy_digest = base_digest;

    let relaxed_decision =
        evaluate_genomic_candidate(&request, &relaxed_policy).to_review_decision();
    assert_eq!(relaxed_decision.verdict, ReviewVerdict::AutoAccept);
    assert!(relaxed_decision.reasons.is_empty());
    assert_ne!(relaxed_decision.review_policy_digest, base_digest);

    let (strict_intent, worker, strict_binding, evidence) = build_routed_fixture(&base_decision);
    assert_eq!(strict_binding.policy_digest, base_digest);
    assert_ne!(
        relaxed_decision.review_policy_digest,
        strict_binding.policy_digest
    );

    let gate = gate_with_valid_agi(&strict_intent, &strict_binding);
    let auth = gate
        .authorize_routed_admitted(
            &strict_intent,
            &worker,
            &strict_binding,
            &evidence,
            &relaxed_decision,
            None,
            200,
            &valid_metrics(),
        )
        .await;

    assert!(
        matches!(auth, AuthorizationDecision::Reject { ref reason } if reason.contains("review route binding")),
        "ContainmentGate deve rejeitar decisão produzida sob política relaxada quando PolicyBinding/intent exige o digest estrito, obteve {auth:?}"
    );
}

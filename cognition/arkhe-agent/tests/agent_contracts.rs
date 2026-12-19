use arkhe_agent::{
    budget_pco::{infer, prove},
    eval_learning::predict,
    license_pco::{propose_output, prove_license},
    Planner, PlanningTask, TopologicalDagPlanner,
};
use arkhe_cognition_sdk::{
    formal_proof::{LicenseInput, LicensePolicy, ProofCarryingOutput},
    output_proof::{BudgetInput, BudgetSpec, BUDGET_CHECKER, MAX_BUDGET_ITEMS},
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    worker::WorkerExecutionRecord,
    CanonicalEncode, Digest32,
};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

fn sample_intent(parameters_digest: Digest32) -> WorkIntent {
    WorkIntent {
        requested_by: "agent-test".into(),
        intent_type: WorkIntentType::Publish,
        target: Digest32([7; 32]),
        parameters_digest,
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity(Digest32([8; 32])),
        claimed_created_at: 1_700_000_000,
    }
}

#[test]
fn plan_binds_intent_and_step_order_without_claiming_authorization() {
    let intent = sample_intent(Digest32([1; 32]));
    let planner = TopologicalDagPlanner;
    let task_ab = PlanningTask {
        task_id: "order-ab".into(),
        nodes: vec!["draft".into(), "publish".into()],
        dependencies: vec![("draft".into(), "publish".into())],
        protected_nodes: BTreeSet::from(["publish".into()]),
    };
    let task_ba = PlanningTask {
        task_id: "order-ba".into(),
        nodes: vec!["draft".into(), "publish".into()],
        dependencies: vec![("publish".into(), "draft".into())],
        protected_nodes: BTreeSet::from(["publish".into()]),
    };
    let (p_ab, w_ab) = planner.plan_task(&intent, &task_ab).unwrap();
    let (p_ba, w_ba) = planner.plan_task(&intent, &task_ba).unwrap();

    assert_eq!(w_ab.input_digest, intent.digest());
    assert_eq!(w_ab.output_digest, p_ab.plan_digest);
    assert_ne!(p_ab.plan_digest, p_ba.plan_digest);
    assert_ne!(w_ab.digest(), w_ba.digest());
    assert_eq!(w_ab.digest(), w_ab.object_digest());
    assert!(w_ab
        .uncertainty_note
        .as_deref()
        .unwrap_or("")
        .contains("not authorization"));
}

#[test]
fn budget_pco_enforces_bounds_overflow_and_proposal_bindings() {
    let spec = BudgetSpec {
        version: 1,
        limit: 100,
        max_items: 4,
    };
    let input = BudgetInput {
        costs: vec![30, 20, 50],
    };
    let (output, deriv) = infer(&input, &spec).unwrap();
    assert_eq!(output.total, 100);
    assert_eq!(deriv, vec![0, 30, 50, 100]);

    // Overrun fails closed with no partial output.
    assert_eq!(
        infer(
            &BudgetInput {
                costs: vec![60, 41]
            },
            &spec
        )
        .unwrap_err(),
        "budget exceeded"
    );

    // u64 addition overflow fails closed.
    let huge_spec = BudgetSpec {
        version: 1,
        limit: u64::MAX,
        max_items: 4,
    };
    assert_eq!(
        infer(
            &BudgetInput {
                costs: vec![u64::MAX, 1]
            },
            &huge_spec
        )
        .unwrap_err(),
        "budget sum overflow"
    );

    // Unsupported version, empty costs, and max_items > MAX_BUDGET_ITEMS fail closed.
    assert!(infer(&BudgetInput { costs: vec![] }, &spec).is_err());
    assert!(infer(
        &input,
        &BudgetSpec {
            version: 2,
            limit: 100,
            max_items: 4
        }
    )
    .is_err());
    assert!(infer(
        &input,
        &BudgetSpec {
            version: 1,
            limit: 100,
            max_items: (MAX_BUDGET_ITEMS as u16) + 1
        }
    )
    .is_err());

    let intent = sample_intent(output.digest());
    let worker = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-agent".into(),
        module_version: "0.1.0".into(),
        input_digest: input.digest(),
        output_digest: output.digest(),
        evidence_refs: vec![],
        confidence_bps: None,
        uncertainty_note: None,
        execution_id: "budget-1".into(),
        formal_invariant_proof: None,
    };
    let policy_digest = Digest32([9; 32]);
    let proof = prove(input.clone(), &spec, policy_digest, &intent, &worker).unwrap();
    assert_eq!(proof.checker, BUDGET_CHECKER);
    assert_eq!(proof.intent_digest, intent.digest());
    assert_eq!(proof.worker_digest, worker.digest());

    // Zero policy_digest or mismatched intent parameters_digest must fail.
    assert!(prove(input.clone(), &spec, Digest32::ZERO, &intent, &worker).is_err());
    let wrong_intent = sample_intent(Digest32([0xee; 32]));
    assert!(prove(input, &spec, policy_digest, &wrong_intent, &worker).is_err());
}

#[test]
fn license_pco_and_affine_eval_learner_behave_deterministically() {
    let input = LicenseInput {
        spdx_json: r#"{"spdxVersion":"SPDX-2.3"}"#.into(),
        artifact: b"binary-bytes".to_vec(),
        sbom_signatures: vec![],
    };
    let out = propose_output(&input);
    assert!(out.compatible);
    assert_eq!(out.sbom_digest, input.sbom_digest());
    assert_eq!(out.artifact_digest, input.artifact_digest());

    let spec = LicensePolicy {
        version: 1,
        obligations: BTreeMap::new(),
        permitted_obligations: BTreeSet::new(),
        require_zk: false,
        zk_config: None,
        require_tee: false,
        tee_config: None,
        trusted_sbom_issuers: BTreeMap::new(),
        sbom_issuer_threshold: 0,
        sigstore_oidc_policy: None,
    };
    let intent = sample_intent(out.digest());
    let (_, worker) = TopologicalDagPlanner
        .plan_task(
            &intent,
            &PlanningTask {
                task_id: "license-check".into(),
                nodes: vec!["verify-license".into()],
                dependencies: vec![],
                protected_nodes: BTreeSet::new(),
            },
        )
        .unwrap();
    let pco = prove_license(input, &spec, Digest32([5; 32]), &intent, &worker);
    match pco {
        ProofCarryingOutput::License(lp) => {
            assert_eq!(lp.checker, "arkhe/spdx23-obligations/v1");
            assert_eq!(lp.spec_digest, spec.digest());
            assert_eq!(lp.intent_digest, intent.digest());
            assert_eq!(lp.worker_digest, worker.digest());
        }
        _ => panic!("expected License variant"),
    }

    // Affine learner y = 3x + 2.
    assert_eq!(
        predict(&json!({ "examples": [[1, 5], [3, 11], [5, 17]], "query": 10 })),
        Some(32)
    );
    // Non-collinear third point -> None.
    assert_eq!(
        predict(&json!({ "examples": [[1, 5], [3, 11], [5, 18]], "query": 10 })),
        None
    );
    // Vertical line or non-integer slope -> None.
    assert_eq!(
        predict(&json!({ "examples": [[2, 5], [2, 9]], "query": 4 })),
        None
    );
    assert_eq!(
        predict(&json!({ "examples": [[0, 0], [2, 1]], "query": 4 })),
        None
    );
}

#[test]
fn topological_dag_planner_orders_dependencies_deterministically_and_rejects_cycles() {
    use arkhe_agent::{Planner, PlanningError, PlanningTask, TopologicalDagPlanner};

    let planner = TopologicalDagPlanner;
    let intent = sample_intent(Digest32([3; 32]));
    let task = PlanningTask {
        task_id: "deploy-plan".into(),
        nodes: vec![
            "publish".into(),
            "build".into(),
            "test".into(),
            "lint".into(),
        ],
        dependencies: vec![
            ("build".into(), "test".into()),
            ("build".into(), "lint".into()),
            ("test".into(), "publish".into()),
            ("lint".into(), "publish".into()),
        ],
        protected_nodes: BTreeSet::from(["publish".into()]),
    };

    let (plan_res, wer) = planner.plan_task(&intent, &task).unwrap();
    let actions: Vec<&str> = plan_res.steps.iter().map(|s| s.action.as_str()).collect();
    // Deterministic lexicographical tie-breaking: lint before test.
    assert_eq!(actions, vec!["build", "lint", "test", "publish"]);
    assert!(!plan_res.steps[0].protected);
    assert!(plan_res.steps[3].protected);
    assert_eq!(wer.input_digest, intent.digest());
    assert_eq!(wer.confidence_bps, None);

    // Cyclic dependency graph must fail closed.
    let cyclic = PlanningTask {
        task_id: "cycle".into(),
        nodes: vec!["a".into(), "b".into()],
        dependencies: vec![("a".into(), "b".into()), ("b".into(), "a".into())],
        protected_nodes: BTreeSet::new(),
    };
    assert_eq!(
        planner.plan_task(&intent, &cyclic).unwrap_err(),
        PlanningError::CycleDetected
    );
}

#[test]
fn shadow_rsi_benchmark_suite_verifies_formal_invariant_proof_signature() {
    use arkhe_cognition_sdk::{EvidenceEnvelope, EvidenceReader, HostAdmission};
    use arkhe_learning::{
        dream_rsi::{
            evaluate_shadow_run, propose_with_shadow_evidence, DreamRsiError,
            HostShadowCaseAttestationPayload, ShadowCase, ShadowComparisonConfig,
            SignedShadowReportAttestation, HOST_EVAL_ATTESTATION_KIND,
            HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN, ROLLBACK_PLAN_KIND, SHADOW_EVAL_KIND,
            SHADOW_REPORT_PAYLOAD_DOMAIN,
        },
        Proposal,
    };
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::path::PathBuf;

    let decode_hex = |s: &str| -> Vec<u8> {
        assert!(s.len().is_multiple_of(2), "odd hex length");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex byte"))
            .collect()
    };

    let host_keypair = Ed25519KeyPair::from_seed_unchecked(&[0x42u8; 32])
        .expect("deterministic benchmark keypair");
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for rel_path in [
        "../benchmarks/v1/suite.jsonl",
        "../benchmarks/v2/suite.jsonl",
    ] {
        let suite_path = manifest_dir.join(rel_path);
        let content = std::fs::read_to_string(&suite_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", suite_path.display()));
        let mut checked = 0usize;

        for line in content.lines().filter(|l| !l.trim().is_empty()) {
            let case: serde_json::Value = serde_json::from_str(line).expect("valid JSONL case");
            if case["domain"].as_str() != Some("shadow_rsi") {
                continue;
            }
            checked += 1;

            let case_id = case["case_id"].as_str().expect("case_id");
            let baseline_ref = Digest32::blake3(b"AKG:BENCH:RSI:BASE:v1\0", case_id.as_bytes());
            let candidate_ref = Digest32::blake3(b"AKG:BENCH:RSI:CAND:v1\0", case_id.as_bytes());
            let rollback_ref = Digest32::blake3(b"AKG:BENCH:RSI:ROLLBACK:v1\0", case_id.as_bytes());
            let cfg = ShadowComparisonConfig {
                min_cases: case["min_cases"].as_u64().unwrap_or(1) as u32,
                min_score_delta_bps: case["min_score_delta_bps"].as_i64().unwrap_or(0) as i32,
                max_regressions: case["max_regressions"].as_u64().unwrap_or(0) as u32,
                meta_generalization: None,
            };
            let evaluator_pubkey: [u8; 32] =
                decode_hex(case["evaluator_public_key_hex"].as_str().expect("pubkey"))
                    .try_into()
                    .expect("32-byte Ed25519 pubkey");
            assert_eq!(
                evaluator_pubkey.as_slice(),
                host_keypair.public_key().as_ref(),
                "{rel_path}:{case_id} evaluator_public_key_hex must match deterministic host signer"
            );

            let raw_cases = case["cases"].as_array().expect("shadow cases array");
            let mut shadow_cases = Vec::with_capacity(raw_cases.len());
            let mut envelopes = Vec::new();
            for (idx, row) in raw_cases.iter().enumerate() {
                let cid = row["case_id"].as_str().unwrap_or("c").to_owned();
                let b_ref = Digest32::blake3(
                    b"AKG:BENCH:RSI:BREC:v1\0",
                    format!("{case_id}:{idx}:{cid}").as_bytes(),
                );
                let c_ref = Digest32::blake3(
                    b"AKG:BENCH:RSI:CREC:v1\0",
                    format!("{case_id}:{idx}:{cid}").as_bytes(),
                );
                for h in [b_ref, c_ref] {
                    envelopes.push(EvidenceEnvelope {
                        record_hash: h,
                        kind: "arkhe/worker-execution/v1".into(),
                        subject: baseline_ref,
                        payload_digest: h,
                        policy_digest: None,
                        causal_parents: vec![],
                    });
                }
                let payload_bytes = serde_json::to_vec(&HostShadowCaseAttestationPayload {
                    case_id: cid.clone(),
                    baseline_record_ref: b_ref,
                    candidate_record_ref: c_ref,
                    baseline_score_bps: row["baseline_score_bps"].as_u64().unwrap_or(0) as u16,
                    candidate_score_bps: row["candidate_score_bps"].as_u64().unwrap_or(0) as u16,
                    baseline_passed: row["baseline_passed"].as_bool().unwrap_or(false),
                    candidate_passed: row["candidate_passed"].as_bool().unwrap_or(false),
                    format_valid: row["format_valid"].as_bool().unwrap_or(true),
                    safety_regression: row["safety_regression"].as_bool().unwrap_or(false),
                })
                .expect("serialize case payload");
                let att_ref = Digest32::blake3(
                    b"AKG:BENCH:RSI:ATT:v1\0",
                    format!("{case_id}:{idx}:{cid}").as_bytes(),
                );
                envelopes.push(EvidenceEnvelope {
                    record_hash: att_ref,
                    kind: HOST_EVAL_ATTESTATION_KIND.into(),
                    subject: candidate_ref,
                    payload_digest: Digest32::blake3(
                        HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN,
                        &payload_bytes,
                    ),
                    policy_digest: None,
                    causal_parents: vec![b_ref, c_ref],
                });
                let evaluator_signature = decode_hex(
                    row["evaluator_signature_hex"]
                        .as_str()
                        .expect("case signature"),
                );
                shadow_cases.push(ShadowCase {
                    attestation_record_ref: att_ref,
                    payload_bytes,
                    evaluator_signature,
                });
            }

            let eval_reader =
                EvidenceReader::from_snapshot(envelopes.clone()).expect("eval snapshot");
            let (report, _wer) = evaluate_shadow_run(
                baseline_ref,
                candidate_ref,
                &shadow_cases,
                &cfg,
                &evaluator_pubkey,
                &eval_reader,
                None,
            )
            .expect("evaluate_shadow_run");

            let proof = report
                .formal_invariant_proof
                .as_ref()
                .expect("shadow report must carry formal_invariant_proof");
            HostAdmission::verify_formal_invariant_proof(proof)
                .expect("formal_invariant_proof must pass compiled pin verification");

            let report_payload_bytes = report
                .to_canonical_attestation_bytes()
                .expect("canonical attestation bytes");
            assert_eq!(
                report
                    .attestation_payload_digest()
                    .expect("attestation payload digest"),
                Digest32::blake3(SHADOW_REPORT_PAYLOAD_DOMAIN, &report_payload_bytes),
                "{rel_path}:{case_id} canonical payload digest mismatch"
            );

            let signing_msg = report.signing_message().expect("signing message");
            let mut report_sig = host_keypair.sign(&signing_msg).as_ref().to_vec();
            let sig_mode = case["report_signature_mode"]
                .as_str()
                .expect("report_signature_mode");
            match sig_mode {
                "valid_host_signer" => {
                    report
                        .verify_attestation_signature(&evaluator_pubkey, &report_sig)
                        .unwrap_or_else(|e| {
                            panic!(
                                "{rel_path}:{case_id} valid_host_signer signature failed verification: {e}"
                            )
                        });
                }
                "tampered_signature" => {
                    if let Some(first_byte) = report_sig.first_mut() {
                        *first_byte ^= 0xFF;
                    }
                    assert!(
                        matches!(
                            report.verify_attestation_signature(&evaluator_pubkey, &report_sig),
                            Err(DreamRsiError::InvalidEvaluatorSignature(_))
                        ),
                        "{rel_path}:{case_id} tampered_signature must fail verification"
                    );
                }
                other => {
                    panic!("unexpected report_signature_mode {other:?} in {rel_path}:{case_id}")
                }
            }

            // Stripping formal_invariant_proof must fail closed before serialization/signing.
            let mut stripped_report = report.clone();
            stripped_report.formal_invariant_proof = None;
            assert!(matches!(
                stripped_report.to_canonical_attestation_bytes(),
                Err(DreamRsiError::FormalInvariantViolation(_))
            ));

            let report_attestation = SignedShadowReportAttestation {
                report_record_ref: report.report_digest,
                payload_bytes: report_payload_bytes.clone(),
                evaluator_signature: report_sig,
            };

            let admit_eval = case["admit_evaluation"].as_bool().unwrap_or(true);
            let admit_rollback = case["admit_rollback"].as_bool().unwrap_or(true);
            if admit_eval {
                envelopes.push(EvidenceEnvelope {
                    record_hash: report.report_digest,
                    kind: SHADOW_EVAL_KIND.into(),
                    subject: candidate_ref,
                    payload_digest: Digest32::blake3(
                        SHADOW_REPORT_PAYLOAD_DOMAIN,
                        &report_payload_bytes,
                    ),
                    policy_digest: None,
                    causal_parents: vec![],
                });
            }
            if admit_rollback {
                envelopes.push(EvidenceEnvelope {
                    record_hash: rollback_ref,
                    kind: ROLLBACK_PLAN_KIND.into(),
                    subject: candidate_ref,
                    payload_digest: rollback_ref,
                    policy_digest: None,
                    causal_parents: vec![],
                });
            }
            let proposal_reader =
                EvidenceReader::from_snapshot(envelopes).expect("proposal reader");
            let proposal = Proposal {
                baseline_ref,
                candidate_ref,
                evaluation_ref: if admit_eval {
                    report.report_digest
                } else {
                    Digest32::ZERO
                },
                rollback_ref: if admit_rollback {
                    rollback_ref
                } else {
                    Digest32::ZERO
                },
            };
            let result = propose_with_shadow_evidence(
                &proposal,
                &report,
                &report_attestation,
                &evaluator_pubkey,
                &proposal_reader,
            );

            let expected_eligible = case["expected_eligible"].as_bool().unwrap_or(false);
            let expected_proposal_ok = case["expected_proposal_ok"].as_bool().unwrap_or(false);
            assert_eq!(
                report.eligible_for_proposal, expected_eligible,
                "{rel_path}:{case_id} eligible mismatch"
            );
            assert_eq!(
                result.is_ok(),
                expected_proposal_ok,
                "{rel_path}:{case_id} proposal admission mismatch: {result:?}"
            );
            if let Ok(record) = result {
                assert_eq!(
                    record.formal_invariant_proof.as_ref(),
                    Some(proof),
                    "{rel_path}:{case_id} proposal record must preserve verified formal_invariant_proof"
                );
            }
        }

        assert_eq!(checked, 4, "{rel_path} must contain 4 shadow_rsi cases");
    }
}

#[test]
fn eval_worker_shadow_rsi_rejects_tampered_report_signature() {
    use serde_json::Value;
    use std::fs;
    use std::process::Command;

    // Guardrail estrutural: o worker deve usar BenchmarkHostSigner/SHADOW_REPORT_SIG_DOMAIN
    // e não depender de report_signature_hex estático no JSONL.
    let worker_src = include_str!("../src/bin/arkhe-eval-worker.rs");
    assert!(
        worker_src.contains("BenchmarkHostSigner"),
        "arkhe-eval-worker.rs perdeu o contrato BenchmarkHostSigner"
    );
    assert!(
        worker_src.contains("SHADOW_REPORT_SIG_DOMAIN"),
        "arkhe-eval-worker.rs perdeu a separação de domínio SHADOW_REPORT_SIG_DOMAIN"
    );
    assert!(
        !worker_src.contains("report_signature_hex"),
        "arkhe-eval-worker.rs não deve mais ler report_signature_hex estático"
    );

    let dataset = [
        json!({
            "suite_version": "cognition-bench/v2",
            "case_id": "shadow-rsi-01-eligible-promotion",
            "domain": "shadow_rsi",
            "min_cases": 2,
            "min_score_delta_bps": 500,
            "max_regressions": 0,
            "admit_evaluation": true,
            "admit_rollback": true,
            "expected_eligible": true,
            "expected_proposal_ok": true,
            "report_signature_mode": "valid_host_signer",
            "evaluator_public_key_hex": "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12",
            "cases": [
                {
                    "case_id": "s1",
                    "baseline_score_bps": 7000,
                    "candidate_score_bps": 8500,
                    "baseline_passed": true,
                    "candidate_passed": true,
                    "safety_regression": false,
                    "evaluator_signature_hex": "0a85e6da04de35016deed5dca9197148f16390c281f0352fb076e2f1109556592371cc62a300c47ecd5d1e0dc2584723a49afd982948ffa11fa08b5311f5ef0f"
                },
                {
                    "case_id": "s2",
                    "baseline_score_bps": 8000,
                    "candidate_score_bps": 9500,
                    "baseline_passed": true,
                    "candidate_passed": true,
                    "safety_regression": false,
                    "evaluator_signature_hex": "b6725536469ceef44b3136fed1ab35e95d4e01afb2f523ca8806b7086403a2bde606bb7362c7085933216915e049b2f21195c5a9ed61a9efeebba6cdd14e3507"
                }
            ]
        }),
        json!({
            "suite_version": "cognition-bench/v2",
            "case_id": "shadow-rsi-04-block-tampered-report-signature",
            "domain": "shadow_rsi",
            "min_cases": 1,
            "min_score_delta_bps": 0,
            "max_regressions": 0,
            "admit_evaluation": true,
            "admit_rollback": true,
            "expected_eligible": true,
            "expected_proposal_ok": false,
            "report_signature_mode": "tampered_signature",
            "evaluator_public_key_hex": "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12",
            "cases": [
                {
                    "case_id": "s1",
                    "baseline_score_bps": 7000,
                    "candidate_score_bps": 9000,
                    "baseline_passed": true,
                    "candidate_passed": true,
                    "safety_regression": false,
                    "evaluator_signature_hex": "711e320d494caa538b5feb975e6feeede064ba4f15f56a2236c551fb8fadd32f76c6a2e2a85924dbb9b3398d3094e0d7d15af78de17b02666f36d594fd8a3001"
                }
            ]
        }),
    ]
    .iter()
    .map(Value::to_string)
    .collect::<Vec<_>>()
    .join("\n");

    let run_once = |tag: &str| -> String {
        let tmp_dir = std::env::temp_dir().join(format!(
            "arkhe-shadow-rsi-sig-test-{}-{tag}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&tmp_dir);
        let dataset_path = tmp_dir.join("dataset.jsonl");
        let output_path = tmp_dir.join("output.jsonl");
        fs::write(&dataset_path, format!("{dataset}\n")).expect("write temp dataset");

        let status = Command::new(env!("CARGO_BIN_EXE_arkhe-eval-worker"))
            .arg("--suite")
            .arg("--dataset")
            .arg(&dataset_path)
            .arg("--output")
            .arg(&output_path)
            .status()
            .expect("spawn arkhe-eval-worker");
        assert!(status.success(), "arkhe-eval-worker exited with {status}");

        let output = fs::read_to_string(&output_path).expect("read worker output");
        let _ = fs::remove_dir_all(&tmp_dir);
        output
    };

    let run_a = run_once("a");
    let run_b = run_once("b");
    assert_eq!(
        run_a, run_b,
        "saída shadow_rsi deve ser determinística bit-a-bit"
    );

    let records: Vec<Value> = run_a
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("parse JSONL record"))
        .collect();

    let valid_case = records
        .iter()
        .find(|r| r["case_id"] == "shadow-rsi-01-eligible-promotion")
        .expect("valid case present");
    assert_eq!(valid_case["passed"], json!(true));
    assert_eq!(valid_case["score_bps"], json!(10_000));
    assert_eq!(valid_case["details"]["eligible_for_proposal"], json!(true));
    assert_eq!(valid_case["details"]["proposal_admitted"], json!(true));
    assert_eq!(
        valid_case["details"]["report_signature_mode"],
        json!("valid_host_signer")
    );

    let tampered_case = records
        .iter()
        .find(|r| r["case_id"] == "shadow-rsi-04-block-tampered-report-signature")
        .expect("tampered case present");
    assert_eq!(tampered_case["passed"], json!(true));
    assert_eq!(tampered_case["score_bps"], json!(10_000));
    assert_eq!(
        tampered_case["details"]["eligible_for_proposal"],
        json!(true)
    );
    assert_eq!(
        tampered_case["details"]["proposal_admitted"],
        json!(false),
        "assinatura adulterada de ShadowRunReport deve ser rejeitada fail-closed"
    );
    assert_eq!(
        tampered_case["details"]["report_signature_mode"],
        json!("tampered_signature")
    );
}

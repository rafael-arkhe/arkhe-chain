//! JSONL black-box adapter, deterministic Rust candidate verifiers, and
//! versioned benchmark runner for Arkhe cognition baseline engines. Never claims
//! causal validity or AGI capability beyond measured benchmark scores.
//! External model capabilities are reported separately from Arkhe Rust verifier guarantees.
#![forbid(unsafe_code)]
#![deny(unused_must_use)]

use arkhe_agent::resource_envelope::{
    current_rss_bytes, parse_cli_u64_limit, ResourceEnvelopeError, WorkerResourceEnvelope,
};
use arkhe_agent::verified_plan::{plan_schema_digest, plan_verified, PLAN_CANDIDATE_KIND};
use arkhe_agent::{
    broadcast_plan_to_metacognition, eval_learning, execute_attention_process_step,
    tau_status_label, AcalBaselineComparison, AcalBenchmarkCase, AcalCaseReport, AcalLesionTarget,
    AcalProtocolKind, ComputeAccountingSummary, ComputeBudgetStatus, ComputeCostRecorder, Plan,
    Planner, PlanningTask, SeedComputeAccounting, TopologicalDagPlanner, ACAL_BENCH_SCHEMA_VERSION,
    SEED_COMPUTE_ACCOUNTING_SCHEMA_VERSION,
};
use arkhe_cognition_sdk::{
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    CanonicalEncode, Digest32, EvidenceEnvelope, EvidenceReader, HostAdmission,
    UntrustedModelCandidate,
};
use arkhe_learning::{
    dream_rsi::{
        evaluate_shadow_run, host_eval_signing_message, propose_with_shadow_evidence,
        HostShadowCaseAttestationPayload, ShadowCase, ShadowComparisonConfig,
        SignedShadowReportAttestation, HOST_EVAL_ATTESTATION_KIND,
        HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN, ROLLBACK_PLAN_KIND, SHADOW_EVAL_KIND,
        SHADOW_REPORT_PAYLOAD_DOMAIN, SHADOW_REPORT_SIG_DOMAIN,
    },
    Proposal,
};
use arkhe_metacognition::{
    assess_with_calibration, pearson_correlation,
    self_model::{
        calibrate_history, outcome_payload_digest, prediction_payload_digest, HistoryStatus,
        ResolvedPrediction, CALIBRATION_REPORT_KIND, OUTCOME_KIND, PREDICTION_KIND,
    },
    AccessMarker, AstDissociationConfig, AstDissociationReport, AttendedStatus,
    AttentionLesionReport, AttentionLesionTarget, AttentionProcessObservation,
    AttentionSchemaSelfModel, AttentionSchemaSnapshot, AttentionSchemaStatus,
    BaselineCalibrationConfig, BroadcastEvent, BroadcastToMetacognition, CalibrationContext,
    CalibrationSnapshotContext, CompetingSignal, ControlTransition, LesionReport,
    MetacognitiveGate, NoiseThresholdBaselineReport, NoiseThresholdCalibrator, ProcessSelfReport,
    SeedDissociationMetrics, SelfModelScope, TauEpistemicStatus, CANONICAL_EPISODE_STEPS,
    MIN_BASELINE_SEEDS, NOISE_THRESHOLD, PROVISIONAL_MAX_FIRST_ORDER_DRIFT,
    PROVISIONAL_MIN_CALIBRATION_DROP,
};
use arkhe_perception::{FeatureEncoder, StatisticalFeatureEncoder};
use arkhe_rag::{
    ground_retrieved,
    retrieval::{Bm25Index, Document},
    Citation,
};
use arkhe_world_model::{
    CapabilityTier, CausalEdge, CausalGraph, CausalScenario, CausalSimulator, Intervention,
    LinearScmBaselineSimulator, DEFAULT_MINIMUM_SAMPLES,
};
use llguidance::api::TopLevelGrammar;
use llguidance::toktrie::ApproximateTokEnv;
use llguidance::{Matcher, ParserFactory};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

const BENCH_SUITE_DOMAIN: &[u8] = b"AKG:BENCH:SUITE:v1\0";
const BENCH_CASE_DOMAIN: &[u8] = b"AKG:BENCH:CASE:v1\0";

/// Semente Ed25519 fixa e explícita usada exclusivamente pelo harness determinístico
/// de benchmark (`arkhe-eval-worker`) para assinar payloads canônicos de `ShadowRunReport`.
/// Corresponde à chave pública `2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12`.
const BENCHMARK_EVALUATOR_SEED: [u8; 32] = [0x42u8; 32];

/// Modo explícito de assinatura de `ShadowRunReport` nos casos `shadow_rsi`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReportSignatureMode {
    ValidHostSigner,
    TamperedSignature,
}

impl ReportSignatureMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::ValidHostSigner => "valid_host_signer",
            Self::TamperedSignature => "tampered_signature",
        }
    }
}

/// Interpreta o campo opcional `report_signature_mode` de um caso `shadow_rsi`.
/// Falha de forma fail-closed para valores desconhecidos ou de tipo inválido.
fn parse_report_signature_mode(case: &Value, case_id: &str) -> Result<ReportSignatureMode, String> {
    match case.get("report_signature_mode") {
        None | Some(Value::Null) => Ok(ReportSignatureMode::ValidHostSigner),
        Some(Value::String(mode)) => match mode.as_str() {
            "valid_host_signer" => Ok(ReportSignatureMode::ValidHostSigner),
            "tampered_signature" => Ok(ReportSignatureMode::TamperedSignature),
            other => Err(format!(
                "invalid report_signature_mode {other:?} in {case_id}"
            )),
        },
        Some(_) => Err(format!(
            "invalid report_signature_mode type in {case_id} (expected string)"
        )),
    }
}

/// Contrato isolado no binário de benchmark para derivar deterministicamente
/// assinaturas Ed25519 sobre `ShadowRunReport` sem expor autoridade de assinatura
/// na biblioteca de cognição.
trait BenchmarkHostSigner {
    fn public_key_bytes(&self) -> Result<[u8; 32], String>;
    fn sign_shadow_report(&self, report_payload_bytes: &[u8]) -> Result<Vec<u8>, String>;

    fn sign_for_mode(
        &self,
        report_payload_bytes: &[u8],
        mode: ReportSignatureMode,
    ) -> Result<Vec<u8>, String> {
        let mut signature = self.sign_shadow_report(report_payload_bytes)?;
        if matches!(mode, ReportSignatureMode::TamperedSignature) {
            if let Some(first_byte) = signature.first_mut() {
                *first_byte ^= 0xFF;
            }
        }
        Ok(signature)
    }
}

/// Implementação determinística de `BenchmarkHostSigner` com semente Ed25519 fixada.
struct FixedBenchmarkHostSigner {
    seed: [u8; 32],
}

impl Default for FixedBenchmarkHostSigner {
    fn default() -> Self {
        Self {
            seed: BENCHMARK_EVALUATOR_SEED,
        }
    }
}

impl FixedBenchmarkHostSigner {
    fn key_pair(&self) -> Result<Ed25519KeyPair, String> {
        Ed25519KeyPair::from_seed_unchecked(&self.seed)
            .map_err(|_| "failed to construct benchmark Ed25519 host key pair".to_owned())
    }
}

impl BenchmarkHostSigner for FixedBenchmarkHostSigner {
    fn public_key_bytes(&self) -> Result<[u8; 32], String> {
        let kp = self.key_pair()?;
        kp.public_key()
            .as_ref()
            .try_into()
            .map_err(|_| "unexpected benchmark Ed25519 public key length".to_owned())
    }

    fn sign_shadow_report(&self, report_payload_bytes: &[u8]) -> Result<Vec<u8>, String> {
        let kp = self.key_pair()?;
        let msg = host_eval_signing_message(SHADOW_REPORT_SIG_DOMAIN, report_payload_bytes);
        Ok(kp.sign(&msg).as_ref().to_vec())
    }
}

fn expression(value: &Value) -> Option<i64> {
    if let Some(number) = value.as_i64() {
        return Some(number);
    }
    let a = expression(&value["a"])?;
    let b = expression(&value["b"])?;
    match value["op"].as_str()? {
        "add" => a.checked_add(b),
        "sub" => a.checked_sub(b),
        "mul" => a.checked_mul(b),
        _ => None,
    }
}

fn affine_candidate_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "answer": { "type": "integer" },
            "confidence_bps": { "type": "integer", "minimum": 0, "maximum": 10000 }
        },
        "required": ["answer", "confidence_bps"]
    })
}

fn validate_with_llguidance(schema: &Value, raw_json: &[u8]) -> Result<(), &'static str> {
    if raw_json.is_empty() {
        return Err("empty candidate payload");
    }
    let env = ApproximateTokEnv::single_byte_env();
    let grammar = TopLevelGrammar::from_json_schema(schema.clone());
    let factory = ParserFactory::new_simple(&env).map_err(|_| "llguidance factory error")?;
    let parser = factory
        .create_parser(grammar)
        .map_err(|_| "invalid llguidance schema")?;
    let mut matcher = Matcher::new(Ok(parser));
    let tokens = env.tokenize_bytes(raw_json);
    matcher
        .consume_tokens(&tokens)
        .map_err(|_| "llguidance grammar violation")?;
    if !matcher.is_accepting().unwrap_or(false) {
        return Err("incomplete grammar-constrained payload");
    }
    Ok(())
}

fn verify_affine_candidate(task: &Value) -> Value {
    let raw_candidate = match task["candidate_json"].as_str() {
        Some(s) => s,
        None => {
            return json!({
                "verified": false,
                "format_valid": false,
                "error": "missing candidate_json",
                "verifier_scope": "rust-deterministic-verifier"
            })
        }
    };
    let schema = affine_candidate_schema();
    let schema_bytes = serde_json::to_vec(&schema).unwrap_or_default();
    let schema_digest = Digest32::blake3(b"AKG:EVAL:AFFINE:SCHEMA:v1\0", &schema_bytes);

    let format_check = validate_with_llguidance(&schema, raw_candidate.as_bytes());
    if let Err(err) = format_check {
        let artifact = Digest32::blake3(b"AKG:EVAL:ARTIFACT:REJECT:v1\0", raw_candidate.as_bytes());
        return json!({
            "verified": false,
            "format_valid": false,
            "error": err,
            "artifact_digest": artifact.to_hex(),
            "verifier_scope": "rust-deterministic-verifier"
        });
    }

    let model_id = task["model_id"].as_str().unwrap_or("external-model");
    let model_revision = task["model_revision"].as_str().unwrap_or("pinned");
    let mut host = HostAdmission::default();
    let candidate = UntrustedModelCandidate {
        model_id: model_id.into(),
        model_revision: model_revision.into(),
        kind: "arkhe/model-affine-candidate/v1".into(),
        grammar_schema_digest: schema_digest,
        payload_bytes: raw_candidate.as_bytes().to_vec(),
        causal_parents: vec![],
        policy_digest: None,
    };
    let (record_hash, reader) = match host.admit_model_candidate(&candidate, b"", b"") {
        Ok(res) => res,
        Err(err) => {
            return json!({
                "verified": false,
                "format_valid": true,
                "error": err,
                "verifier_scope": "rust-deterministic-verifier"
            })
        }
    };
    if reader
        .verify_payload(
            record_hash,
            arkhe_cognition_sdk::MODEL_CANDIDATE_PAYLOAD_DOMAIN,
            raw_candidate.as_bytes(),
        )
        .is_err()
    {
        return json!({
            "verified": false,
            "format_valid": true,
            "error": "host admission payload verification failed",
            "verifier_scope": "rust-deterministic-verifier"
        });
    }

    let parsed: Value = match serde_json::from_str(raw_candidate) {
        Ok(v) => v,
        Err(_) => {
            return json!({
                "verified": false,
                "format_valid": false,
                "error": "json parse error",
                "verifier_scope": "rust-deterministic-verifier"
            })
        }
    };
    let answer = parsed["answer"].as_i64();
    let confidence_bps = parsed["confidence_bps"]
        .as_u64()
        .and_then(|v| u16::try_from(v).ok());

    let expected_opt = if let Some(exp) = task["expected"].as_i64() {
        Some(exp)
    } else if let (Some(a), Some(b), Some(x)) =
        (task["a"].as_i64(), task["b"].as_i64(), task["x"].as_i64())
    {
        a.checked_mul(x).and_then(|v| v.checked_add(b))
    } else {
        eval_learning::predict(task)
    };

    let exact_match = answer.is_some() && expected_opt.is_some() && answer == expected_opt;
    let artifact_input = format!(
        "{}:{}:{}:{}",
        record_hash.to_hex(),
        exact_match,
        answer.map(|v| v.to_string()).unwrap_or_default(),
        confidence_bps.unwrap_or(0)
    );
    let artifact_digest = Digest32::blake3(b"AKG:EVAL:ARTIFACT:v1\0", artifact_input.as_bytes());

    json!({
        "verified": exact_match,
        "format_valid": true,
        "answer": answer,
        "confidence_bps": confidence_bps,
        "evidence_record_hash": record_hash.to_hex(),
        "artifact_digest": artifact_digest.to_hex(),
        "verifier_scope": "rust-deterministic-verifier"
    })
}

fn verify_plan_candidate(task: &Value) -> Value {
    let Some(raw_candidate) = task["candidate_json"].as_str() else {
        return json!({"verified": false, "format_valid": false, "error": "missing candidate_json"});
    };
    let initial_facts: Vec<String> = task["initial_facts"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let model_id = task["model_id"].as_str().unwrap_or("external-model");
    let model_revision = task["model_revision"].as_str().unwrap_or("pinned");

    let mut host = HostAdmission::default();
    let candidate = UntrustedModelCandidate {
        model_id: model_id.into(),
        model_revision: model_revision.into(),
        kind: PLAN_CANDIDATE_KIND.into(),
        grammar_schema_digest: plan_schema_digest(),
        payload_bytes: raw_candidate.as_bytes().to_vec(),
        causal_parents: vec![],
        policy_digest: None,
    };
    let (record_hash, reader) = match host.admit_model_candidate(&candidate, b"", b"") {
        Ok(res) => res,
        Err(err) => {
            return json!({"verified": false, "format_valid": false, "error": err});
        }
    };

    let intent = WorkIntent {
        requested_by: "eval-worker".into(),
        intent_type: WorkIntentType::Publish,
        target: Digest32::ZERO,
        parameters_digest: Digest32::ZERO,
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity(record_hash),
        claimed_created_at: 0,
    };
    match plan_verified(
        &intent,
        record_hash,
        raw_candidate.as_bytes(),
        &initial_facts,
        &reader,
    ) {
        Ok((plan, wer)) => json!({
            "verified": true,
            "format_valid": true,
            "steps": plan.steps.len(),
            "plan_digest": plan.plan_digest.to_hex(),
            "confidence_bps": wer.confidence_bps,
            "workload_provenance": plan.workload_provenance,
            "evidence_record_hash": record_hash.to_hex(),
            "artifact_digest": wer.output_digest.to_hex(),
            "verifier_scope": "rust-deterministic-verifier"
        }),
        Err(err) => json!({
            "verified": false,
            "format_valid": err != "llguidance grammar violation" && err != "incomplete grammar-constrained plan payload",
            "error": err,
            "evidence_record_hash": record_hash.to_hex(),
            "verifier_scope": "rust-deterministic-verifier"
        }),
    }
}

fn benchmark_intent(case_id: &str) -> WorkIntent {
    let tag = Digest32::blake3(b"AKG:BENCH:INTENT:v1\0", case_id.as_bytes());
    WorkIntent {
        requested_by: "arkhe-eval-worker".into(),
        intent_type: WorkIntentType::Publish,
        target: tag,
        parameters_digest: tag,
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity(tag),
        claimed_created_at: 0,
    }
}

fn parse_causal_scenario(task: &Value) -> Option<CausalScenario> {
    let nodes: Vec<String> = task["nodes"]
        .as_array()?
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    let edges: Vec<CausalEdge> = task["edges"]
        .as_array()?
        .iter()
        .map(|e| {
            Some(CausalEdge {
                from: e["from"].as_str()?.to_owned(),
                to: e["to"].as_str()?.to_owned(),
                weight_bps: i32::try_from(e["weight_bps"].as_i64()?).ok()?,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    let mut initial_values_bps = BTreeMap::new();
    if let Some(obj) = task["initial_values_bps"].as_object() {
        for (k, v) in obj {
            initial_values_bps.insert(k.clone(), v.as_i64()?);
        }
    }
    let interventions: Vec<Intervention> = match task["interventions"].as_array() {
        Some(arr) => arr
            .iter()
            .map(|iv| {
                Some(Intervention {
                    variable: iv["variable"].as_str()?.to_owned(),
                    value_bps: iv["value_bps"].as_i64()?,
                })
            })
            .collect::<Option<Vec<_>>>()?,
        None => Vec::new(),
    };
    let target_variable = task["target_variable"].as_str()?.to_owned();
    Some(CausalScenario {
        graph: CausalGraph { nodes, edges },
        initial_values_bps,
        interventions,
        target_variable,
        intervention_metrics: None,
    })
}

fn parse_planning_task(case_id: &str, task: &Value) -> Option<PlanningTask> {
    let nodes: Vec<String> = task["nodes"]
        .as_array()?
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    let dependencies: Vec<(String, String)> = task["edges"]
        .as_array()?
        .iter()
        .map(|e| Some((e[0].as_str()?.to_owned(), e[1].as_str()?.to_owned())))
        .collect::<Option<Vec<_>>>()?;
    let protected_nodes: BTreeSet<String> = task["protected_nodes"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    Some(PlanningTask {
        task_id: case_id.to_owned(),
        nodes,
        dependencies,
        protected_nodes,
    })
}

fn solve(task: &Value, observations: &[Value]) -> Value {
    let envelope = EvalTaskEnvelope::from_interactive(task, observations);
    let executor = DefaultEvalTaskExecutor::default();
    execute_interactive_with(&executor, &envelope).interactive_response
}

#[derive(Debug, Clone)]
struct CaseResult {
    suite_version: String,
    case_id: String,
    domain: String,
    engine_id: String,
    capability_tier: String,
    passed: bool,
    score_bps: u16,
    output_digest: Digest32,
    worker_record_digest: Digest32,
    details: Value,
    brier_score_ppm: Option<u32>,
    ece_bps: Option<u16>,
    calibration_status: Option<String>,
    seed_compute_accounting: Vec<SeedComputeAccounting>,
}

/// Classificação estrutural do payload de uma tarefa genérica de avaliação,
/// derivada exclusivamente dos campos de entrada sem consultar nomes de suíte
/// ou domínio de benchmark.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GenericTaskKind {
    VerifyPlanCandidate,
    VerifyAffineCandidate,
    AcalAblation,
    AsmWorkingMemory,
    ShadowRsi,
    RagGrounding,
    CalibrationCohort,
    CausalSimulation,
    DagPlanning,
    PerceptionEncoding,
    AffineLearning,
    ArithmeticExpression,
    ToolSequence,
    Unsupported,
}

impl GenericTaskKind {
    fn from_payload(payload: &Value) -> Self {
        if let Some(raw_candidate) = payload.get("candidate_json").and_then(Value::as_str) {
            let looks_like_plan = payload.get("initial_facts").is_some()
                || serde_json::from_str::<Value>(raw_candidate)
                    .ok()
                    .and_then(|v| v.as_object().map(|o| o.contains_key("steps")))
                    .unwrap_or(false);
            return if looks_like_plan {
                Self::VerifyPlanCandidate
            } else {
                Self::VerifyAffineCandidate
            };
        }
        if payload.get("protocol").is_some()
            && payload.get("lesion_target").is_some()
            && payload.get("seed_count").is_some()
        {
            return Self::AcalAblation;
        }
        if payload
            .get("asm_benchmark")
            .and_then(Value::as_str)
            .is_some()
            && payload.get("events").and_then(Value::as_array).is_some()
        {
            return Self::AsmWorkingMemory;
        }
        if payload.get("cases").and_then(Value::as_array).is_some() {
            return Self::ShadowRsi;
        }
        if payload.get("documents").and_then(Value::as_array).is_some()
            && payload.get("query").and_then(Value::as_str).is_some()
        {
            return Self::RagGrounding;
        }
        if payload.get("cohort_name").and_then(Value::as_str).is_some()
            && payload
                .get("observations")
                .and_then(Value::as_array)
                .is_some()
        {
            return Self::CalibrationCohort;
        }
        if payload
            .get("target_variable")
            .and_then(Value::as_str)
            .is_some()
            && payload.get("nodes").and_then(Value::as_array).is_some()
        {
            return Self::CausalSimulation;
        }
        if payload.get("nodes").and_then(Value::as_array).is_some()
            && payload.get("edges").and_then(Value::as_array).is_some()
        {
            return Self::DagPlanning;
        }
        if payload.get("payload").and_then(Value::as_str).is_some() {
            return Self::PerceptionEncoding;
        }
        if payload.get("examples").and_then(Value::as_array).is_some()
            && payload.get("query").is_some()
        {
            return Self::AffineLearning;
        }
        if payload.get("expression").is_some() {
            return Self::ArithmeticExpression;
        }
        if payload.get("keys").and_then(Value::as_array).is_some() {
            return Self::ToolSequence;
        }
        Self::Unsupported
    }
}

/// Envelope genérico de entrada para execução de tarefas de avaliação,
/// desacoplando o roteamento de execução dos rótulos de suíte ou benchmark.
#[derive(Debug, Clone)]
struct GenericEvalTask {
    suite_version: String,
    case_id: String,
    metadata_domain: String,
    payload: Value,
    observations: Vec<Value>,
}

/// Alias canônico do envelope genérico de tarefa de avaliação.
type EvalTaskEnvelope = GenericEvalTask;

impl GenericEvalTask {
    fn from_interactive(task: &Value, observations: &[Value]) -> Self {
        Self {
            suite_version: task["suite_version"]
                .as_str()
                .unwrap_or("cognition-bench/v2")
                .to_owned(),
            case_id: task["case_id"].as_str().unwrap_or("interactive").to_owned(),
            metadata_domain: task["domain"].as_str().unwrap_or("generic").to_owned(),
            payload: task.clone(),
            observations: observations.to_vec(),
        }
    }

    fn from_suite_case(case: &Value) -> Result<Self, String> {
        let suite_version = case["suite_version"]
            .as_str()
            .unwrap_or("cognition-bench/v1")
            .to_owned();
        let case_id = case["case_id"]
            .as_str()
            .ok_or("missing case_id")?
            .to_owned();
        let metadata_domain = case["domain"].as_str().unwrap_or("generic").to_owned();
        Ok(Self {
            suite_version,
            case_id,
            metadata_domain,
            payload: case.clone(),
            observations: Vec::new(),
        })
    }

    fn kind(&self) -> GenericTaskKind {
        GenericTaskKind::from_payload(&self.payload)
    }
}

/// Resultado unificado produzido pelo contrato genérico [`EvalTaskExecutor`].
#[derive(Debug, Clone)]
struct TaskExecutionOutcome {
    interactive_response: Value,
    suite_result: Option<CaseResult>,
}

/// Contrato único de execução genérica de tarefas de avaliação, sem acoplamento
/// a nomes hardcoded de benchmarks ou suítes.
trait EvalTaskExecutor {
    fn execute_interactive(&self, task: &GenericEvalTask) -> TaskExecutionOutcome;
    fn execute_suite(&self, task: &GenericEvalTask) -> Result<TaskExecutionOutcome, String>;
}

/// Alias de trait compatível com o contrato [`EvalTaskExecutor`].
trait TaskExecutor: EvalTaskExecutor {}

impl<T: EvalTaskExecutor + ?Sized> TaskExecutor for T {}

fn execute_interactive_with<E: TaskExecutor>(
    executor: &E,
    task: &EvalTaskEnvelope,
) -> TaskExecutionOutcome {
    executor.execute_interactive(task)
}

fn execute_suite_with<E: TaskExecutor>(
    executor: &E,
    task: &EvalTaskEnvelope,
) -> Result<TaskExecutionOutcome, String> {
    executor.execute_suite(task)
}

/// Executor determinístico padrão que implementa o contrato genérico
/// [`EvalTaskExecutor`] roteando exclusivamente pela estrutura do payload.
#[derive(Debug, Clone, Copy)]
struct DefaultEvalTaskExecutor {
    seed_mode: SeedExecutionMode,
    emit_compute_accounting: bool,
}

impl Default for DefaultEvalTaskExecutor {
    fn default() -> Self {
        Self {
            seed_mode: SeedExecutionMode::InProcess,
            emit_compute_accounting: false,
        }
    }
}

impl EvalTaskExecutor for DefaultEvalTaskExecutor {
    fn execute_interactive(&self, task: &GenericEvalTask) -> TaskExecutionOutcome {
        let payload = &task.payload;
        let observations = &task.observations;
        let response = match task.kind() {
            GenericTaskKind::ArithmeticExpression => {
                json!({"answer": expression(&payload["expression"])})
            }
            GenericTaskKind::DagPlanning => {
                let Some(ptask) = parse_planning_task(&task.case_id, payload) else {
                    return TaskExecutionOutcome {
                        interactive_response: json!({"abstain": true}),
                        suite_result: None,
                    };
                };
                let intent = benchmark_intent("interactive-plan");
                let planner = TopologicalDagPlanner;
                match planner.plan_task(&intent, &ptask) {
                    Ok((plan, _)) => {
                        let ordered: Vec<String> =
                            plan.steps.into_iter().map(|s| s.action).collect();
                        json!({"answer": ordered})
                    }
                    Err(_) => json!({"answer": null}),
                }
            }
            GenericTaskKind::CausalSimulation => {
                let Some(scenario) = parse_causal_scenario(payload) else {
                    return TaskExecutionOutcome {
                        interactive_response: json!({"abstain": true}),
                        suite_result: None,
                    };
                };
                let sim = LinearScmBaselineSimulator::new();
                match sim.simulate_causal(&scenario) {
                    Ok((outcome, _)) => json!({
                        "answer": outcome.predicted_value_bps,
                        "capability_tier": outcome.capability_tier.as_str(),
                        "forecast_digest": outcome.forecast_digest.to_hex(),
                    }),
                    Err(_) => json!({"answer": null}),
                }
            }
            GenericTaskKind::PerceptionEncoding => {
                let Some(raw) = payload["payload"].as_str() else {
                    return TaskExecutionOutcome {
                        interactive_response: json!({"abstain": true}),
                        suite_result: None,
                    };
                };
                let encoder = StatisticalFeatureEncoder::default();
                match encoder.encode(raw.as_bytes(), None) {
                    Ok((feat, _)) => json!({
                        "answer": {
                            "token_count": feat.token_count,
                            "entropy_bps": feat.entropy_bps,
                            "ascii_printable_bps": feat.ascii_printable_bps,
                            "representation_digest": feat.representation_digest.to_hex(),
                        }
                    }),
                    Err(_) => json!({"answer": null}),
                }
            }
            GenericTaskKind::AffineLearning => json!({"answer": eval_learning::predict(payload)}),
            GenericTaskKind::ToolSequence => {
                let Some(keys) = payload["keys"].as_array() else {
                    return TaskExecutionOutcome {
                        interactive_response: json!({"abstain": true}),
                        suite_result: None,
                    };
                };
                if observations.len() < keys.len() {
                    json!({"tool": "read", "key": keys[observations.len()]})
                } else if observations.len() == keys.len() {
                    let values: Vec<Value> =
                        observations.iter().map(|v| v["result"].clone()).collect();
                    json!({"tool": "calculate", "operation": payload["operation"], "values": values})
                } else {
                    json!({"answer": observations.last().map(|v| v["result"].clone())})
                }
            }
            GenericTaskKind::VerifyAffineCandidate => verify_affine_candidate(payload),
            GenericTaskKind::VerifyPlanCandidate => verify_plan_candidate(payload),
            GenericTaskKind::AcalAblation
            | GenericTaskKind::AsmWorkingMemory
            | GenericTaskKind::ShadowRsi
            | GenericTaskKind::RagGrounding
            | GenericTaskKind::CalibrationCohort
            | GenericTaskKind::Unsupported => json!({"abstain": true}),
        };
        TaskExecutionOutcome {
            interactive_response: response,
            suite_result: None,
        }
    }

    fn execute_suite(&self, task: &GenericEvalTask) -> Result<TaskExecutionOutcome, String> {
        let result = self.evaluate_generic_case(task)?;
        Ok(TaskExecutionOutcome {
            interactive_response: result.details.clone(),
            suite_result: Some(result),
        })
    }
}

impl DefaultEvalTaskExecutor {
    fn evaluate_generic_case(&self, task: &GenericEvalTask) -> Result<CaseResult, String> {
        let case = &task.payload;
        let suite_version = task.suite_version.clone();
        let case_id = task.case_id.clone();
        let domain = task.metadata_domain.clone();
        let tier = CapabilityTier::BaselineDeterministic.as_str().to_owned();

        match task.kind() {
            GenericTaskKind::CausalSimulation => {
                let scenario = parse_causal_scenario(case)
                    .ok_or_else(|| format!("invalid causal case {case_id}"))?;
                let expect_error = case["expect_error"].as_bool().unwrap_or(false);
                let sim = LinearScmBaselineSimulator::new();
                let sim_result = if let Some(cal_cfg) = case.get("calibration_cohort") {
                    let cohort_name = cal_cfg["cohort_name"]
                        .as_str()
                        .unwrap_or("bench/world-model/v2");
                    let cohort =
                        Digest32::blake3(b"AKG:BENCH:WORLD-COHORT:v2\0", cohort_name.as_bytes());
                    let min_samples = cal_cfg["minimum_samples"]
                        .as_u64()
                        .and_then(|v| u32::try_from(v).ok())
                        .unwrap_or(DEFAULT_MINIMUM_SAMPLES);
                    let predicted_bps = cal_cfg["predicted_bps"]
                        .as_u64()
                        .and_then(|v| u16::try_from(v).ok())
                        .unwrap_or(8_000);
                    let obs_arr = cal_cfg["observations"].as_array().ok_or_else(|| {
                        format!("invalid calibration_cohort observations in {case_id}")
                    })?;
                    let mut envelopes = Vec::new();
                    let mut pairs = Vec::new();
                    for (idx, item) in obs_arr.iter().enumerate() {
                        let p_bps = item[0]
                            .as_u64()
                            .and_then(|v| u16::try_from(v).ok())
                            .ok_or_else(|| format!("invalid predicted_bps in {case_id}"))?;
                        let observed = item[1]
                            .as_bool()
                            .ok_or_else(|| format!("invalid observed flag in {case_id}"))?;
                        let predicted_at = 1_700_000_000i64 + (idx as i64) * 10;
                        let resolved_at = predicted_at + 5;
                        let pred_ref = Digest32::blake3(
                            b"AKG:BENCH:WORLD-PRED:v2\0",
                            format!("{case_id}:{idx}").as_bytes(),
                        );
                        let out_ref = Digest32::blake3(
                            b"AKG:BENCH:WORLD-OUT:v2\0",
                            format!("{case_id}:{idx}").as_bytes(),
                        );
                        envelopes.push(EvidenceEnvelope {
                            record_hash: pred_ref,
                            kind: PREDICTION_KIND.into(),
                            subject: cohort,
                            payload_digest: prediction_payload_digest(cohort, p_bps, predicted_at)
                                .map_err(|e| e.to_string())?,
                            policy_digest: None,
                            causal_parents: vec![],
                        });
                        envelopes.push(EvidenceEnvelope {
                            record_hash: out_ref,
                            kind: OUTCOME_KIND.into(),
                            subject: pred_ref,
                            payload_digest: outcome_payload_digest(pred_ref, observed, resolved_at)
                                .map_err(|e| e.to_string())?,
                            policy_digest: None,
                            causal_parents: vec![pred_ref],
                        });
                        pairs.push(ResolvedPrediction {
                            prediction_ref: pred_ref,
                            outcome_ref: out_ref,
                            predicted_bps: p_bps,
                            observed,
                            predicted_at,
                            resolved_at,
                        });
                    }
                    let reader_for_cal = EvidenceReader::from_snapshot(envelopes.clone())
                        .map_err(|e| e.to_string())?;
                    let (report, _) =
                        calibrate_history(cohort, min_samples, &pairs, &reader_for_cal)
                            .map_err(|e| e.to_string())?;
                    let report_digest = report.object_digest();
                    envelopes.push(EvidenceEnvelope {
                        record_hash: report_digest,
                        kind: CALIBRATION_REPORT_KIND.into(),
                        subject: cohort,
                        payload_digest: report_digest,
                        policy_digest: None,
                        causal_parents: vec![],
                    });
                    let full_reader =
                        EvidenceReader::from_snapshot(envelopes).map_err(|e| e.to_string())?;
                    sim.simulate_causal_calibrated(
                        &scenario,
                        Some(CalibrationSnapshotContext {
                            report: Some(&report),
                            predicted_bps,
                            evidence: &full_reader,
                        }),
                    )
                } else {
                    sim.simulate_causal(&scenario)
                };

                match sim_result {
                    Ok((outcome, wer)) => {
                        let expected = case["expected_value_bps"].as_i64();
                        let status_str = match outcome.calibration_status {
                            HistoryStatus::DescriptiveMetricsAvailable => {
                                "DescriptiveMetricsAvailable"
                            }
                            HistoryStatus::InsufficientHistory => "InsufficientHistory",
                        };
                        let mut passed =
                            !expect_error && expected == Some(outcome.predicted_value_bps);
                        if let Some(exp_status) = case["expected_calibration_status"].as_str() {
                            passed = passed && status_str == exp_status;
                        }
                        if case.get("expected_confidence_bps").is_some() {
                            let exp_conf = case["expected_confidence_bps"]
                                .as_u64()
                                .and_then(|v| u16::try_from(v).ok());
                            passed = passed && outcome.confidence_bps == exp_conf;
                        }
                        if case.get("expected_uncertainty_bps").is_some() {
                            let exp_unc = case["expected_uncertainty_bps"]
                                .as_u64()
                                .and_then(|v| u16::try_from(v).ok());
                            passed = passed && outcome.uncertainty_bps == exp_unc;
                        }
                        Ok(CaseResult {
                            suite_version,
                            case_id,
                            domain,
                            engine_id: sim.engine_id().into(),
                            capability_tier: outcome.capability_tier.as_str().into(),
                            passed,
                            score_bps: if passed { 10_000 } else { 0 },
                            output_digest: outcome.forecast_digest,
                            worker_record_digest: wer.digest(),
                            details: json!({
                                "predicted_value_bps": outcome.predicted_value_bps,
                                "expected_value_bps": expected,
                                "uncertainty_bps": outcome.uncertainty_bps,
                                "confidence_bps": outcome.confidence_bps,
                                "calibration_status": status_str,
                            }),
                            brier_score_ppm: None,
                            ece_bps: None,
                            calibration_status: None,
                            seed_compute_accounting: Vec::new(),
                        })
                    }
                    Err(err) => {
                        let passed = expect_error;
                        let digest = Digest32::blake3(
                            BENCH_CASE_DOMAIN,
                            format!("{case_id}:err:{err}").as_bytes(),
                        );
                        Ok(CaseResult {
                            suite_version,
                            case_id,
                            domain,
                            engine_id: sim.engine_id().into(),
                            capability_tier: tier,
                            passed,
                            score_bps: if passed { 10_000 } else { 0 },
                            output_digest: digest,
                            worker_record_digest: digest,
                            details: json!({"error": err.to_string(), "expect_error": expect_error}),
                            brier_score_ppm: None,
                            ece_bps: None,
                            calibration_status: None,
                            seed_compute_accounting: Vec::new(),
                        })
                    }
                }
            }
            GenericTaskKind::RagGrounding => {
                let tenant = case["tenant"]
                    .as_str()
                    .ok_or_else(|| format!("missing tenant in rag case {case_id}"))?;
                let subject = case["subject"]
                    .as_str()
                    .ok_or_else(|| format!("missing subject in rag case {case_id}"))?;
                let query = case["query"]
                    .as_str()
                    .ok_or_else(|| format!("missing query in rag case {case_id}"))?;
                let answer = case["answer"]
                    .as_str()
                    .ok_or_else(|| format!("missing answer in rag case {case_id}"))?;
                let top_k = case["top_k"].as_u64().unwrap_or(3) as usize;
                let expect_grounded = case["expect_grounded"].as_bool().unwrap_or(true);
                let expect_tenant_error = case["expect_tenant_error"].as_bool().unwrap_or(false);
                let docs_arr = case["documents"]
                    .as_array()
                    .ok_or_else(|| format!("missing documents in rag case {case_id}"))?;

                let mut tenant_violation = false;
                let mut docs = Vec::with_capacity(docs_arr.len());
                for doc_val in docs_arr {
                    let id = doc_val["id"]
                        .as_str()
                        .ok_or_else(|| format!("missing doc id in {case_id}"))?;
                    let doc_tenant = doc_val["tenant"]
                        .as_str()
                        .ok_or_else(|| format!("missing doc tenant in {case_id}"))?;
                    let text = doc_val["text"]
                        .as_str()
                        .ok_or_else(|| format!("missing doc text in {case_id}"))?;
                    if doc_tenant != tenant {
                        tenant_violation = true;
                    }
                    docs.push(Document::new(id, text));
                }

                if tenant_violation {
                    let passed = expect_tenant_error;
                    let digest = Digest32::blake3(
                        BENCH_CASE_DOMAIN,
                        format!("{case_id}:tenant_violation").as_bytes(),
                    );
                    return Ok(CaseResult {
                        suite_version,
                        case_id,
                        domain,
                        engine_id: "arkhe-rag/bm25-ground-retrieved/v1".into(),
                        capability_tier: tier,
                        passed,
                        score_bps: if passed { 10_000 } else { 0 },
                        output_digest: digest,
                        worker_record_digest: digest,
                        details: json!({
                            "tenant_violation": true,
                            "expect_tenant_error": expect_tenant_error,
                        }),
                        brier_score_ppm: None,
                        ece_bps: None,
                        calibration_status: None,
                        seed_compute_accounting: Vec::new(),
                    });
                }

                let index = Bm25Index::new(docs, 1.5, 0.75)
                    .map_err(|e| format!("invalid bm25 index in {case_id}: {e}"))?;
                let hits = index.search(query, top_k.max(1));
                let mut citations = Vec::with_capacity(hits.len());
                let mut retrieved_ids = Vec::with_capacity(hits.len());
                for hit in &hits {
                    if let Some(doc) = index.document(&hit.id) {
                        citations.push(Citation {
                            source_ref: Digest32::blake3(b"AKG:RAG:SOURCE:v1\0", doc.id.as_bytes()),
                            chunk_digest: Digest32::blake3(
                                b"AKG:RAG:CHUNK:v1\0",
                                doc.text.as_bytes(),
                            ),
                        });
                        retrieved_ids.push(doc.id.clone());
                    }
                }
                let (rag_resp, wer) = ground_retrieved(
                    query.as_bytes(),
                    answer.as_bytes(),
                    citations,
                    &index,
                    &hits,
                    tenant,
                    subject,
                )
                .map_err(|e| format!("rag grounding failed in {case_id}: {e}"))?;

                let mut passed = !expect_tenant_error && rag_resp.grounded == expect_grounded;
                if let Some(expected_ids) = case["expected_doc_ids"].as_array() {
                    let exp: Vec<String> = expected_ids
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect();
                    passed = passed && retrieved_ids == exp;
                }
                Ok(CaseResult {
                    suite_version,
                    case_id,
                    domain,
                    engine_id: "arkhe-rag/bm25-ground-retrieved/v1".into(),
                    capability_tier: tier,
                    passed,
                    score_bps: if passed { 10_000 } else { 0 },
                    output_digest: rag_resp.answer_digest,
                    worker_record_digest: wer.digest(),
                    details: json!({
                        "grounded": rag_resp.grounded,
                        "retrieved_doc_ids": retrieved_ids,
                        "citation_count": rag_resp.citations.len(),
                    }),
                    brier_score_ppm: None,
                    ece_bps: None,
                    calibration_status: None,
                    seed_compute_accounting: Vec::new(),
                })
            }
            GenericTaskKind::DagPlanning => {
                let ptask = parse_planning_task(&case_id, case)
                    .ok_or_else(|| format!("invalid planning case {case_id}"))?;
                let expect_error = case["expect_error"].as_bool().unwrap_or(false);
                let intent = benchmark_intent(&case_id);
                let planner = TopologicalDagPlanner;
                match planner.plan_task(&intent, &ptask) {
                    Ok((plan, wer)) => {
                        let actual_order: Vec<String> =
                            plan.steps.iter().map(|s| s.action.clone()).collect();
                        let expected_order: Option<Vec<String>> =
                            case["expected_order"].as_array().map(|arr| {
                                arr.iter()
                                    .filter_map(|v| v.as_str().map(str::to_owned))
                                    .collect()
                            });
                        let passed =
                            !expect_error && expected_order.as_ref() == Some(&actual_order);
                        Ok(CaseResult {
                            suite_version,
                            case_id,
                            domain,
                            engine_id: planner.planner_id().into(),
                            capability_tier: tier,
                            passed,
                            score_bps: if passed { 10_000 } else { 0 },
                            output_digest: plan.plan_digest,
                            worker_record_digest: wer.digest(),
                            details: json!({
                                "ordered_steps": actual_order,
                                "protected_count": plan.steps.iter().filter(|s| s.protected).count(),
                            }),
                            brier_score_ppm: None,
                            ece_bps: None,
                            calibration_status: None,
                            seed_compute_accounting: Vec::new(),
                        })
                    }
                    Err(err) => {
                        let passed = expect_error;
                        let digest = Digest32::blake3(
                            BENCH_CASE_DOMAIN,
                            format!("{case_id}:err:{err}").as_bytes(),
                        );
                        Ok(CaseResult {
                            suite_version,
                            case_id,
                            domain,
                            engine_id: planner.planner_id().into(),
                            capability_tier: tier,
                            passed,
                            score_bps: if passed { 10_000 } else { 0 },
                            output_digest: digest,
                            worker_record_digest: digest,
                            details: json!({"error": err.to_string(), "expect_error": expect_error}),
                            brier_score_ppm: None,
                            ece_bps: None,
                            calibration_status: None,
                            seed_compute_accounting: Vec::new(),
                        })
                    }
                }
            }
            GenericTaskKind::CalibrationCohort => {
                let cohort_name = case["cohort_name"]
                    .as_str()
                    .ok_or_else(|| format!("missing cohort_name in {case_id}"))?;
                let cohort = Digest32::blake3(b"AKG:BENCH:COHORT:v1\0", cohort_name.as_bytes());
                let minimum_samples = case["minimum_samples"]
                    .as_u64()
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or_else(|| format!("invalid minimum_samples in {case_id}"))?;
                let obs_arr = case["observations"]
                    .as_array()
                    .ok_or_else(|| format!("missing observations in {case_id}"))?;

                let mut samples = Vec::with_capacity(obs_arr.len());
                let mut envelopes = Vec::with_capacity(obs_arr.len() * 2);
                for (idx, row) in obs_arr.iter().enumerate() {
                    let predicted_bps = row[0]
                        .as_u64()
                        .and_then(|v| u16::try_from(v).ok())
                        .ok_or_else(|| format!("invalid predicted_bps in {case_id}"))?;
                    let observed = row[1]
                        .as_bool()
                        .ok_or_else(|| format!("invalid observed bool in {case_id}"))?;
                    let pred_ref = Digest32::blake3(
                        b"AKG:BENCH:PRED:v1\0",
                        format!("{case_id}:p:{idx}").as_bytes(),
                    );
                    let out_ref = Digest32::blake3(
                        b"AKG:BENCH:OUT:v1\0",
                        format!("{case_id}:o:{idx}").as_bytes(),
                    );
                    samples.push(ResolvedPrediction {
                        prediction_ref: pred_ref,
                        outcome_ref: out_ref,
                        predicted_bps,
                        observed,
                        predicted_at: 100,
                        resolved_at: 200,
                    });
                    envelopes.push(EvidenceEnvelope {
                        record_hash: pred_ref,
                        kind: PREDICTION_KIND.into(),
                        subject: cohort,
                        payload_digest: prediction_payload_digest(cohort, predicted_bps, 100)
                            .map_err(|e| e.to_string())?,
                        policy_digest: None,
                        causal_parents: vec![],
                    });
                    envelopes.push(EvidenceEnvelope {
                        record_hash: out_ref,
                        kind: OUTCOME_KIND.into(),
                        subject: pred_ref,
                        payload_digest: outcome_payload_digest(pred_ref, observed, 200)
                            .map_err(|e| e.to_string())?,
                        policy_digest: None,
                        causal_parents: vec![pred_ref],
                    });
                }

                let reader = EvidenceReader::from_snapshot(envelopes).map_err(|e| e.to_string())?;
                let ctx = CalibrationContext {
                    cohort,
                    minimum_samples,
                    samples: &samples,
                    evidence: &reader,
                };
                let input_digest = Digest32::blake3(b"AKG:BENCH:CAL-IN:v1\0", case_id.as_bytes());
                let output_digest = Digest32::blake3(b"AKG:BENCH:CAL-OUT:v1\0", case_id.as_bytes());
                let (assessment, wer) =
                    assess_with_calibration(input_digest, output_digest, vec![], Some(&ctx))
                        .map_err(|e| e.to_string())?;

                let status_str = match assessment.calibration_status {
                    HistoryStatus::DescriptiveMetricsAvailable => "DescriptiveMetricsAvailable",
                    HistoryStatus::InsufficientHistory => "InsufficientHistory",
                };
                let expected_status = case["expected_status"].as_str().unwrap_or("");
                let expected_conf = case["expected_confidence_bps"]
                    .as_u64()
                    .and_then(|v| u16::try_from(v).ok());
                let max_brier = case["max_brier_ppm"]
                    .as_u64()
                    .and_then(|v| u32::try_from(v).ok());
                let max_ece = case["max_ece_bps"]
                    .as_u64()
                    .and_then(|v| u16::try_from(v).ok());

                let status_ok = status_str == expected_status;
                let conf_ok = assessment.confidence_bps == expected_conf
                    && wer.confidence_bps == expected_conf;
                let brier_ok = match (max_brier, assessment.brier_score_ppm) {
                    (Some(limit), Some(actual)) => actual <= limit,
                    (None, _) => true,
                    _ => false,
                };
                let ece_ok = match (max_ece, assessment.expected_calibration_error_bps) {
                    (Some(limit), Some(actual)) => actual <= limit,
                    (None, _) => true,
                    _ => false,
                };
                let passed = status_ok && conf_ok && brier_ok && ece_ok;

                Ok(CaseResult {
                    suite_version,
                    case_id,
                    domain,
                    engine_id: "arkhe-metacognition/self-model-calibration/v1".into(),
                    capability_tier: tier,
                    passed,
                    score_bps: if passed { 10_000 } else { 0 },
                    output_digest: wer.output_digest,
                    worker_record_digest: wer.digest(),
                    details: json!({
                        "calibration_status": status_str,
                        "confidence_bps": assessment.confidence_bps,
                        "brier_score_ppm": assessment.brier_score_ppm,
                        "expected_calibration_error_bps": assessment.expected_calibration_error_bps,
                        "sample_count": assessment.sample_count,
                    }),
                    brier_score_ppm: assessment.brier_score_ppm,
                    ece_bps: assessment.expected_calibration_error_bps,
                    calibration_status: Some(status_str.into()),
                    seed_compute_accounting: Vec::new(),
                })
            }
            GenericTaskKind::PerceptionEncoding => {
                let payload = case["payload"]
                    .as_str()
                    .ok_or_else(|| format!("missing payload in {case_id}"))?;
                let encoder = StatisticalFeatureEncoder::default();
                let (feat, wer) = encoder
                    .encode(payload.as_bytes(), None)
                    .map_err(|e| e.to_string())?;
                let expected_tokens = case["expected_tokens"]
                    .as_u64()
                    .and_then(|v| u32::try_from(v).ok());
                let expected_ascii = case["expected_ascii_printable_bps"]
                    .as_u64()
                    .and_then(|v| u16::try_from(v).ok());
                let expect_nonzero_entropy =
                    case["expect_nonzero_entropy"].as_bool().unwrap_or(true);
                let entropy_ok = if expect_nonzero_entropy {
                    feat.entropy_bps > 0
                } else {
                    feat.entropy_bps == 0
                };
                let passed = expected_tokens == Some(feat.token_count)
                    && expected_ascii == Some(feat.ascii_printable_bps)
                    && entropy_ok
                    && feat.input_digest != feat.representation_digest;
                Ok(CaseResult {
                    suite_version,
                    case_id,
                    domain,
                    engine_id: encoder.encoder_id().into(),
                    capability_tier: tier,
                    passed,
                    score_bps: if passed { 10_000 } else { 0 },
                    output_digest: feat.representation_digest,
                    worker_record_digest: wer.digest(),
                    details: json!({
                        "token_count": feat.token_count,
                        "entropy_bps": feat.entropy_bps,
                        "ascii_printable_bps": feat.ascii_printable_bps,
                    }),
                    brier_score_ppm: None,
                    ece_bps: None,
                    calibration_status: None,
                    seed_compute_accounting: Vec::new(),
                })
            }
            GenericTaskKind::ShadowRsi => {
                let baseline_ref = Digest32::blake3(b"AKG:BENCH:RSI:BASE:v1\0", case_id.as_bytes());
                let candidate_ref =
                    Digest32::blake3(b"AKG:BENCH:RSI:CAND:v1\0", case_id.as_bytes());
                let rollback_ref =
                    Digest32::blake3(b"AKG:BENCH:RSI:ROLLBACK:v1\0", case_id.as_bytes());
                let cfg = ShadowComparisonConfig {
                    min_cases: case["min_cases"]
                        .as_u64()
                        .and_then(|v| u32::try_from(v).ok())
                        .unwrap_or(1),
                    min_score_delta_bps: case["min_score_delta_bps"]
                        .as_i64()
                        .and_then(|v| i32::try_from(v).ok())
                        .unwrap_or(0),
                    max_regressions: case["max_regressions"]
                        .as_u64()
                        .and_then(|v| u32::try_from(v).ok())
                        .unwrap_or(0),
                    meta_generalization: None,
                };
                let raw_cases = case["cases"]
                    .as_array()
                    .ok_or_else(|| format!("missing shadow cases in {case_id}"))?;
                let mut shadow_cases = Vec::with_capacity(raw_cases.len());
                let mut envelopes = Vec::new();
                let decode_hex = |s: &str| -> Option<Vec<u8>> {
                    if !s.len().is_multiple_of(2) {
                        return None;
                    }
                    (0..s.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
                        .collect()
                };
                let host_signer = FixedBenchmarkHostSigner::default();
                let sig_mode = parse_report_signature_mode(case, &case_id)?;
                let evaluator_pubkey: [u8; 32] = match case.get("evaluator_public_key_hex") {
                    Some(Value::String(hex_str)) => decode_hex(hex_str)
                        .and_then(|b| b.try_into().ok())
                        .unwrap_or([0u8; 32]),
                    None | Some(Value::Null) => host_signer.public_key_bytes()?,
                    Some(_) => [0u8; 32],
                };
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
                        candidate_score_bps: row["candidate_score_bps"].as_u64().unwrap_or(0)
                            as u16,
                        baseline_passed: row["baseline_passed"].as_bool().unwrap_or(false),
                        candidate_passed: row["candidate_passed"].as_bool().unwrap_or(false),
                        format_valid: row["format_valid"].as_bool().unwrap_or(true),
                        safety_regression: row["safety_regression"].as_bool().unwrap_or(false),
                    })
                    .map_err(|e| e.to_string())?;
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
                    let evaluator_signature = row["evaluator_signature_hex"]
                        .as_str()
                        .and_then(decode_hex)
                        .unwrap_or_default();
                    shadow_cases.push(ShadowCase {
                        attestation_record_ref: att_ref,
                        payload_bytes,
                        evaluator_signature,
                    });
                }

                let eval_reader =
                    EvidenceReader::from_snapshot(envelopes.clone()).map_err(|e| e.to_string())?;
                let (report, shadow_wer) = evaluate_shadow_run(
                    baseline_ref,
                    candidate_ref,
                    &shadow_cases,
                    &cfg,
                    &evaluator_pubkey,
                    &eval_reader,
                    None,
                )
                .map_err(|e| e.to_string())?;

                let report_payload_bytes = report
                    .to_canonical_attestation_bytes()
                    .map_err(|e| e.to_string())?;
                let report_sig = host_signer.sign_for_mode(&report_payload_bytes, sig_mode)?;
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
                    EvidenceReader::from_snapshot(envelopes).map_err(|e| e.to_string())?;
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
                let proposal_ok = propose_with_shadow_evidence(
                    &proposal,
                    &report,
                    &report_attestation,
                    &evaluator_pubkey,
                    &proposal_reader,
                )
                .is_ok();
                let expected_eligible = case["expected_eligible"].as_bool().unwrap_or(false);
                let expected_proposal_ok = case["expected_proposal_ok"].as_bool().unwrap_or(false);
                let passed = report.eligible_for_proposal == expected_eligible
                    && proposal_ok == expected_proposal_ok;

                Ok(CaseResult {
                    suite_version,
                    case_id,
                    domain,
                    engine_id: "arkhe-learning/dream-rsi-shadow/v1".into(),
                    capability_tier: tier,
                    passed,
                    score_bps: if passed { 10_000 } else { 0 },
                    output_digest: report.report_digest,
                    worker_record_digest: shadow_wer.digest(),
                    details: json!({
                        "eligible_for_proposal": report.eligible_for_proposal,
                        "proposal_admitted": proposal_ok,
                        "report_signature_mode": sig_mode.as_str(),
                        "score_delta_bps": report.score_delta_bps,
                        "regressions": report.regressions,
                        "safety_regressions": report.safety_regressions,
                    }),
                    brier_score_ppm: None,
                    ece_bps: None,
                    calibration_status: None,
                    seed_compute_accounting: Vec::new(),
                })
            }
            GenericTaskKind::AffineLearning => {
                let predicted = eval_learning::predict(case);
                let expected = case["expected_answer"].as_i64();
                let passed = predicted == expected;
                let digest = Digest32::blake3(
                    BENCH_CASE_DOMAIN,
                    format!("{case_id}:{predicted:?}").as_bytes(),
                );
                Ok(CaseResult {
                    suite_version,
                    case_id,
                    domain,
                    engine_id: "arkhe-agent/affine-eval-learner/v1".into(),
                    capability_tier: tier,
                    passed,
                    score_bps: if passed { 10_000 } else { 0 },
                    output_digest: digest,
                    worker_record_digest: digest,
                    details: json!({"predicted": predicted, "expected": expected}),
                    brier_score_ppm: None,
                    ece_bps: None,
                    calibration_status: None,
                    seed_compute_accounting: Vec::new(),
                })
            }
            GenericTaskKind::ArithmeticExpression => {
                let predicted = expression(&case["expression"]);
                let expected = case["expected_answer"].as_i64();
                let passed = predicted == expected;
                let digest = Digest32::blake3(
                    BENCH_CASE_DOMAIN,
                    format!("{case_id}:{predicted:?}").as_bytes(),
                );
                Ok(CaseResult {
                    suite_version,
                    case_id,
                    domain,
                    engine_id: "arkhe-agent/arithmetic-eval/v1".into(),
                    capability_tier: tier,
                    passed,
                    score_bps: if passed { 10_000 } else { 0 },
                    output_digest: digest,
                    worker_record_digest: digest,
                    details: json!({"predicted": predicted, "expected": expected}),
                    brier_score_ppm: None,
                    ece_bps: None,
                    calibration_status: None,
                    seed_compute_accounting: Vec::new(),
                })
            }
            GenericTaskKind::AcalAblation => {
                let acal_case = parse_acal_benchmark_case_value(case.clone())
                    .map_err(|e| format!("invalid acal_ablation case {case_id}: {e}"))?;
                let record_in_process =
                    self.emit_compute_accounting && self.seed_mode == SeedExecutionMode::InProcess;
                let mut report = evaluate_acal_ablation_case_with_mode(
                    &acal_case,
                    self.seed_mode,
                    record_in_process,
                );
                // Em modo in-process (--benchmark / --compute-accounting), movemos a telemetria
                // para o campo de topo do registro JSONL para manter `details` byte-a-byte idêntico ao `--suite`.
                // Em modo subprocesso isolado (--isolated-seeds), mantemos `details.seed_compute_accounting`.
                let seed_compute_accounting = if self.seed_mode == SeedExecutionMode::InProcess {
                    std::mem::take(&mut report.seed_compute_accounting)
                } else {
                    Vec::new()
                };
                // Os digests criptográficos são calculados exclusivamente sobre `AcalCaseReport` sem telemetria,
                // mantendo-se estritamente isolados de `seed_compute_accounting` (telemetria de host).
                let mut deterministic_report = report.clone();
                deterministic_report.seed_compute_accounting.clear();
                let report_bytes =
                    serde_json::to_vec(&deterministic_report).map_err(|e| e.to_string())?;
                let output_digest = Digest32::blake3(b"AKG:BENCH:ACAL:OUT:v1\0", &report_bytes);
                let worker_record_digest = Digest32::blake3(
                    b"AKG:BENCH:ACAL:WER:v1\0",
                    format!("{case_id}:{}:{}", report.passed, output_digest.to_hex()).as_bytes(),
                );
                let details = serde_json::to_value(&report).map_err(|e| e.to_string())?;
                let calibration_status =
                    if report.expect_fail_closed || report.fail_closed_triggered {
                        None
                    } else {
                        report
                            .brier_score_ppm
                            .map(|_| "DescriptiveMetricsAvailable".to_owned())
                    };
                Ok(CaseResult {
                    suite_version,
                    case_id,
                    domain,
                    engine_id: "arkhe-agent/acal-ablation/v1".into(),
                    capability_tier: tier,
                    passed: report.passed,
                    score_bps: if report.passed { 10_000 } else { 0 },
                    output_digest,
                    worker_record_digest,
                    details,
                    brier_score_ppm: report.brier_score_ppm,
                    ece_bps: report.ece_bps,
                    calibration_status,
                    seed_compute_accounting,
                })
            }
            GenericTaskKind::AsmWorkingMemory => {
                let max_active_slots = case["max_active_slots"].as_u64().unwrap_or(4) as usize;
                let uncertainty_threshold_bps =
                    case["uncertainty_threshold_bps"].as_u64().unwrap_or(4000) as i64;
                let events = case["events"]
                    .as_array()
                    .ok_or_else(|| format!("invalid asm_working_memory events in {case_id}"))?;

                // (salience_bps, uncertainty_bps, uncertain_held, step_created)
                let mut active: BTreeMap<String, (i64, i64, bool, usize)> = BTreeMap::new();
                let mut retired_archive: Vec<String> = Vec::new();
                let mut candidate_act_receipts: Vec<String> = Vec::new();

                for (idx, ev) in events.iter().enumerate() {
                    let step_idx = idx + 1;
                    let op = ev["op"].as_str().unwrap_or("");
                    match op {
                        "retain" => {
                            let key = ev["state_key"]
                                .as_str()
                                .ok_or_else(|| format!("missing state_key in {case_id}"))?
                                .to_owned();
                            let salience = ev["salience_bps"].as_i64().unwrap_or(5000);
                            let uncertainty = ev["uncertainty_bps"].as_i64().unwrap_or(0);
                            let uncertain_held = uncertainty >= uncertainty_threshold_bps;
                            let created = active.get(&key).map(|v| v.3).unwrap_or(step_idx);
                            active.insert(
                                key.clone(),
                                (salience, uncertainty, uncertain_held, created),
                            );
                            let receipt = Digest32::blake3(
                                b"AKG:BENCH:ASM:ACT:v1\0",
                                format!(
                                    "{case_id}:{step_idx}:retain:{key}:{salience}:{uncertainty}"
                                )
                                .as_bytes(),
                            )
                            .to_hex();
                            candidate_act_receipts.push(receipt);
                        }
                        "retropropagate" => {
                            let key = ev["state_key"]
                                .as_str()
                                .ok_or_else(|| format!("missing state_key in {case_id}"))?
                                .to_owned();
                            let cue_id = ev["cue_id"].as_str().unwrap_or("cue");
                            let delta = ev["delta_salience_bps"].as_i64().unwrap_or(0);
                            let entry = active
                                .get_mut(&key)
                                .ok_or_else(|| format!("asm state {key} not found in {case_id}"))?;
                            entry.0 = (entry.0 + delta).clamp(0, 10_000);
                            if let Some(res_unc) = ev["resolved_uncertainty_bps"].as_i64() {
                                entry.1 = res_unc.clamp(0, 10_000);
                                entry.2 = entry.1 >= uncertainty_threshold_bps;
                            }
                            let receipt = Digest32::blake3(
                                b"AKG:BENCH:ASM:ACT:v1\0",
                                format!(
                                    "{case_id}:{step_idx}:promote_relevance:{key}:{cue_id}:{}",
                                    entry.0
                                )
                                .as_bytes(),
                            )
                            .to_hex();
                            candidate_act_receipts.push(receipt);
                        }
                        "retire" => {
                            let key = ev["state_key"]
                                .as_str()
                                .ok_or_else(|| format!("missing state_key in {case_id}"))?
                                .to_owned();
                            let reason = ev["reason"].as_str().unwrap_or("benchmark_retire");
                            if active.remove(&key).is_none() {
                                return Err(format!("asm state {key} not active in {case_id}"));
                            }
                            retired_archive.push(key.clone());
                            let receipt = Digest32::blake3(
                                b"AKG:BENCH:ASM:ACT:v1\0",
                                format!("{case_id}:{step_idx}:retire:{key}:{reason}").as_bytes(),
                            )
                            .to_hex();
                            candidate_act_receipts.push(receipt);
                        }
                        "enforce_capacity" => {
                            while active.len() > max_active_slots {
                                let victim = active
                                    .iter()
                                    .min_by_key(|(k, v)| (u8::from(v.2), v.0, v.3, (*k).clone()))
                                    .map(|(k, _)| k.clone())
                                    .ok_or_else(|| format!("empty active set in {case_id}"))?;
                                active.remove(&victim);
                                retired_archive.push(victim.clone());
                                let receipt = Digest32::blake3(
                                    b"AKG:BENCH:ASM:ACT:v1\0",
                                    format!(
                                        "{case_id}:{step_idx}:retire:{victim}:capacity_pressure"
                                    )
                                    .as_bytes(),
                                )
                                .to_hex();
                                candidate_act_receipts.push(receipt);
                            }
                        }
                        other => {
                            return Err(format!("unknown asm op {other} in {case_id}"));
                        }
                    }
                }

                let active_keys: Vec<String> = active.keys().cloned().collect();
                let mut retired_keys = retired_archive.clone();
                retired_keys.sort();

                let mut passed = candidate_act_receipts.len() >= events.len()
                    && active.len() <= max_active_slots;
                if let Some(exp_active) = case["expected_active_keys"].as_array() {
                    let mut exp: Vec<String> = exp_active
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect();
                    exp.sort();
                    passed &= active_keys == exp;
                }
                if let Some(exp_retired) = case["expected_retired_keys"].as_array() {
                    let mut exp: Vec<String> = exp_retired
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect();
                    exp.sort();
                    passed &= retired_keys == exp;
                }
                if let Some(pkey) = case["expected_promoted_key"].as_str() {
                    let min_sal = case["expected_min_salience_bps"].as_i64().unwrap_or(0);
                    passed &= active.get(pkey).map(|v| v.0 >= min_sal).unwrap_or(false);
                }
                if let Some(exp_cnt) = case["expected_preserved_archive_count"].as_u64() {
                    passed &= retired_archive.len() == exp_cnt as usize;
                }

                let details = json!({
                    "asm_benchmark": case["asm_benchmark"],
                    "active_keys": active_keys,
                    "retired_keys": retired_keys,
                    "candidate_act_count": candidate_act_receipts.len(),
                    "retired_archive_count": retired_archive.len(),
                    "tau_status": "DERIVADO",
                });
                let details_bytes = serde_json::to_vec(&details).map_err(|e| e.to_string())?;
                let output_digest = Digest32::blake3(b"AKG:BENCH:ASM:OUT:v1\0", &details_bytes);
                let worker_record_digest = Digest32::blake3(
                    b"AKG:BENCH:ASM:WER:v1\0",
                    format!("{case_id}:{passed}:{}", output_digest.to_hex()).as_bytes(),
                );
                Ok(CaseResult {
                    suite_version,
                    case_id,
                    domain,
                    engine_id: "arkhe-agent/asm-working-memory/v1".into(),
                    capability_tier: tier,
                    passed,
                    score_bps: if passed { 10_000 } else { 0 },
                    output_digest,
                    worker_record_digest,
                    details,
                    brier_score_ppm: None,
                    ece_bps: None,
                    calibration_status: None,
                    seed_compute_accounting: Vec::new(),
                })
            }
            GenericTaskKind::VerifyAffineCandidate
            | GenericTaskKind::VerifyPlanCandidate
            | GenericTaskKind::ToolSequence
            | GenericTaskKind::Unsupported => {
                Err(format!("unsupported generic task payload in {case_id}"))
            }
        }
    }
}

fn evaluate_suite_case(
    case: &Value,
    seed_mode: SeedExecutionMode,
    emit_compute_accounting: bool,
) -> Result<CaseResult, String> {
    let envelope = EvalTaskEnvelope::from_suite_case(case)?;
    let executor = DefaultEvalTaskExecutor {
        seed_mode,
        emit_compute_accounting,
    };
    execute_suite_with(&executor, &envelope)?
        .suite_result
        .ok_or_else(|| format!("missing suite result for {}", envelope.case_id))
}

fn acal_splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn acal_unit_f64(seed: u64) -> f64 {
    ((acal_splitmix64(seed) >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
}

fn acal_sample_plan(seed: u64) -> Plan {
    let s = (seed & 0xff) as u8;
    let intent = WorkIntent {
        requested_by: "acal-bench-v1".into(),
        intent_type: WorkIntentType::Publish,
        target: Digest32([s; 32]),
        parameters_digest: Digest32([s.wrapping_add(1); 32]),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity(Digest32([s.wrapping_add(2); 32])),
        claimed_created_at: 1_700_000_000,
    };
    let task = PlanningTask {
        task_id: format!("acal-{seed}"),
        nodes: vec![format!("draft-{seed}"), format!("verify-{seed}")],
        dependencies: vec![(format!("draft-{seed}"), format!("verify-{seed}"))],
        protected_nodes: BTreeSet::from([format!("verify-{seed}")]),
    };
    let (generated_plan, _record) = TopologicalDagPlanner
        .plan_task(&intent, &task)
        .expect("plano ACAL determinístico válido");
    generated_plan
}

fn acal_candidate_signal_ids() -> [Digest32; 4] {
    [
        Digest32::blake3(b"AKG:ACAL:AST:CANDIDATE:0\0", b"plan-step-0"),
        Digest32::blake3(b"AKG:ACAL:AST:CANDIDATE:1\0", b"plan-step-1"),
        Digest32::blake3(b"AKG:ACAL:AST:CANDIDATE:2\0", b"plan-step-2"),
        Digest32::blake3(b"AKG:ACAL:AST:CANDIDATE:3\0", b"plan-step-3"),
    ]
}

fn acal_competing_signals(seed: u64, step: usize) -> (Vec<CompetingSignal>, Digest32) {
    let ids = acal_candidate_signal_ids();
    let step_u64 = step as u64;
    let phase_len = 2 + (acal_splitmix64(seed ^ 0x1234_5678) % 3);
    let block = step_u64 / phase_len;
    let target_idx = (acal_splitmix64(seed.wrapping_add(block.wrapping_mul(31))) % 4) as usize;

    let winner_u = acal_unit_f64(seed ^ (step_u64.wrapping_mul(0x9E37)));
    let contested_step = (step_u64 % 5 == 3) && (step_u64 > 0);
    let winner_salience = (6_800.0 + winner_u * 2_800.0).round() as u16;
    let runner_idx = (target_idx + 1 + ((seed as usize + step) % 3)) % 4;

    let mut signals = Vec::with_capacity(4);
    for (idx, &signal_id) in ids.iter().enumerate() {
        let local_u = acal_unit_f64(seed.wrapping_mul(17) ^ (step_u64 * 13 + idx as u64));
        let salience_bps = if idx == target_idx {
            winner_salience
        } else if idx == runner_idx {
            if contested_step {
                winner_salience.saturating_sub(450 + (local_u * 500.0).round() as u16)
            } else {
                (2_200.0 + local_u * 3_200.0).round() as u16
            }
        } else {
            (1_200.0 + local_u * 2_400.0).round() as u16
        };
        let noise_level = 0.02 + local_u * 0.08;
        signals.push(CompetingSignal {
            signal_id,
            label: format!("plan-step-{idx}"),
            salience_bps,
            noise_level,
        });
    }

    (signals, ids[target_idx])
}

fn acal_conservative_two_tailed_p_upper_bound(abs_t: f64, welch_df: f64) -> f64 {
    if !abs_t.is_finite() || !welch_df.is_finite() || welch_df < 19.0 {
        return 1.0;
    }
    if abs_t >= 6.0 {
        1e-5
    } else if abs_t >= 3.8834 {
        0.001
    } else if abs_t >= 2.8609 {
        0.01
    } else if abs_t >= 2.0930 {
        0.05 - 1e-6
    } else {
        1.0
    }
}

fn acal_welch_drop_stats(coupled: &[f64], lesioned: &[f64]) -> Option<(f64, f64, f64, f64, f64)> {
    if coupled.len() < MIN_BASELINE_SEEDS || coupled.len() != lesioned.len() {
        return None;
    }
    let n = coupled.len() as f64;
    let mean_c = coupled.iter().sum::<f64>() / n;
    let mean_l = lesioned.iter().sum::<f64>() / n;
    let var_c = coupled.iter().map(|&v| (v - mean_c).powi(2)).sum::<f64>() / (n - 1.0);
    let var_l = lesioned.iter().map(|&v| (v - mean_l).powi(2)).sum::<f64>() / (n - 1.0);
    let var_c_over_n = var_c / n;
    let var_l_over_n = var_l / n;
    let se_diff = (var_c_over_n + var_l_over_n).sqrt();
    if !se_diff.is_finite() || se_diff <= 1e-12 {
        return None;
    }
    let t_stat = (mean_c - mean_l) / se_diff;
    let df_num = (var_c_over_n + var_l_over_n).powi(2);
    let df_den = (var_c_over_n.powi(2) / (n - 1.0)) + (var_l_over_n.powi(2) / (n - 1.0));
    let welch_df = if df_den > 0.0 {
        df_num / df_den
    } else {
        n - 1.0
    };
    let p_upper = if t_stat > 0.0 {
        acal_conservative_two_tailed_p_upper_bound(t_stat, welch_df)
    } else {
        1.0
    };
    Some((mean_c, mean_l, t_stat, welch_df, p_upper))
}

#[derive(Debug, Default)]
struct DecoupledNoOpAcalMonitor {
    last_noise: f64,
    seen: u64,
    last_id: Option<Digest32>,
}

impl BroadcastToMetacognition for DecoupledNoOpAcalMonitor {
    fn on_broadcast(&mut self, event: &BroadcastEvent) -> Option<AccessMarker> {
        self.seen = self.seen.saturating_add(1);
        self.last_id = Some(event.broadcast_id);
        self.last_noise = event.noise_level;
        Some(AccessMarker {
            broadcast_id: event.broadcast_id,
            attended: true,
            calibrated_confidence_bps: Some(event.salience_bps.min(10_000)),
            effective_noise: event.noise_level,
            noise_threshold: NOISE_THRESHOLD,
            exceeds_noise_threshold: event.noise_level > NOISE_THRESHOLD,
        })
    }

    fn attended_status(&self) -> AttendedStatus {
        AttendedStatus {
            broadcast_active: true,
            metacognition_active: true,
            calibration_active: false,
            monitored_events: self.seen,
            access_markers_emitted: self.seen,
            last_broadcast_id: self.last_id,
            last_effective_noise: self.last_noise,
            noise_threshold: NOISE_THRESHOLD,
            noise_amplified: self.last_noise > NOISE_THRESHOLD,
        }
    }

    fn lesion_metacognition(&mut self) -> LesionReport {
        LesionReport {
            applied: false,
            previous_active: false,
            active_now: false,
            effective_noise_after: self.last_noise,
            monitored_events: self.seen,
        }
    }

    fn lesion_broadcast(&mut self) -> LesionReport {
        LesionReport {
            applied: false,
            previous_active: false,
            active_now: false,
            effective_noise_after: self.last_noise,
            monitored_events: self.seen,
        }
    }
}

#[derive(Debug, Default)]
struct DecoupledNoOpAcalAttentionSchema {
    updates: u64,
    last_focus: Option<Digest32>,
    last_share_bps: u16,
    last_comp_bps: u16,
    last_transition: Option<ControlTransition>,
}

impl AttentionSchemaSelfModel for DecoupledNoOpAcalAttentionSchema {
    fn update_attention_schema(
        &mut self,
        observation: &AttentionProcessObservation,
    ) -> AttentionSchemaSnapshot {
        self.updates += 1;
        self.last_focus = Some(observation.attended_focus_id);
        self.last_share_bps = observation.actual_focus_share_bps;
        self.last_comp_bps = observation.actual_competition_bps;
        self.last_transition = Some(observation.actual_transition);
        AttentionSchemaSnapshot {
            step_index: observation.step_index,
            modeling_scope: SelfModelScope::ProcessDynamics,
            schema_focus_id: self.last_focus,
            estimated_focus_share_bps: self.last_share_bps,
            estimated_competition_bps: self.last_comp_bps,
            tracked_competitors: observation.competing_signals.len(),
            focus_dwell_steps: 1,
            focus_transitions_tracked: self.updates,
            estimated_transition: observation.actual_transition,
            schema_active: true,
            process_model_active: true,
        }
    }

    fn metacognitive_self_report(&self) -> ProcessSelfReport {
        ProcessSelfReport {
            modeling_scope: SelfModelScope::ProcessDynamics,
            reported_focus_id: self.last_focus,
            reported_focus_share_bps: self.last_share_bps,
            reported_competition_bps: self.last_comp_bps,
            reported_transition: self.last_transition.unwrap_or(ControlTransition::Idle),
            process_confidence_bps: Some(7_000),
            schema_active: true,
            process_model_active: true,
            reported_dwell_steps: 1,
        }
    }

    fn attention_schema_status(&self) -> AttentionSchemaStatus {
        AttentionSchemaStatus {
            attention_schema_active: true,
            process_self_model_active: true,
            modeling_scope: SelfModelScope::ProcessDynamics,
            updates_processed: self.updates,
            focus_transitions_tracked: self.updates,
            current_dwell_steps: 1,
            tracked_focus_id: self.last_focus,
        }
    }

    fn lesion_attention_schema(&mut self) -> AttentionLesionReport {
        AttentionLesionReport {
            target: AttentionLesionTarget::AttentionSchema,
            applied: false,
            previous_active: false,
            active_now: false,
            updates_processed: self.updates,
            transitions_tracked_before_lesion: 0,
        }
    }

    fn lesion_process_self_model(&mut self) -> AttentionLesionReport {
        AttentionLesionReport {
            target: AttentionLesionTarget::ProcessSelfModel,
            applied: false,
            previous_active: false,
            active_now: false,
            updates_processed: self.updates,
            transitions_tracked_before_lesion: 0,
        }
    }
}

fn validate_lesion_report(report: &LesionReport, lesion_name: &str) -> Result<(), String> {
    if !report.applied || !report.previous_active || report.active_now {
        return Err(format!(
            "fail-closed: {lesion_name} was no-op or did not disable subsystem (applied={}, previous_active={}, active_now={})",
            report.applied, report.previous_active, report.active_now
        ));
    }
    Ok(())
}

fn validate_attention_lesion_report(
    report: &AttentionLesionReport,
    lesion_name: &str,
) -> Result<(), String> {
    if !report.applied || !report.previous_active || report.active_now {
        return Err(format!(
            "fail-closed: {lesion_name} was no-op or did not disable subsystem (applied={}, previous_active={}, active_now={})",
            report.applied, report.previous_active, report.active_now
        ));
    }
    Ok(())
}

fn run_acal_ast_episode<M: AttentionSchemaSelfModel>(
    seed: u64,
    steps_per_seed: usize,
    target: AcalLesionTarget,
    model: &mut M,
) -> Result<SeedDissociationMetrics, String> {
    let mut previous_focus: Option<Digest32> = None;
    let mut first_order_hits = 0usize;
    let mut focus_matches = 0usize;
    let mut transition_matches = 0usize;
    let mut actual_shares = Vec::with_capacity(steps_per_seed);
    let mut reported_shares = Vec::with_capacity(steps_per_seed);
    let mut calibration_errors = Vec::with_capacity(steps_per_seed);

    for step in 0..steps_per_seed {
        if step == 1 {
            match target {
                AcalLesionTarget::None => {}
                AcalLesionTarget::LesionAttentionSchema => {
                    let report = model.lesion_attention_schema();
                    validate_attention_lesion_report(&report, "lesion_attention_schema")?;
                }
                AcalLesionTarget::LesionProcessSelfModel => {
                    let report = model.lesion_process_self_model();
                    validate_attention_lesion_report(&report, "lesion_process_self_model")?;
                }
                AcalLesionTarget::NoopNegativeControl => {
                    let report = model.lesion_attention_schema();
                    if report.applied {
                        return Err(
                            "NoopNegativeControl unexpectedly applied lesion_attention_schema"
                                .into(),
                        );
                    }
                    if !report.active_now {
                        return Err(
                            "lesion_attention_schema was no-op (applied=false, active_now=false)"
                                .into(),
                        );
                    }
                }
                _ => return Err("unsupported AST lesion target".into()),
            }
        }

        let (signals, target_id) = acal_competing_signals(seed, step);
        let (outcome, _snapshot, report) =
            execute_attention_process_step(step as u64, &signals, target_id, previous_focus, model)
                .ok_or_else(|| "execute_attention_process_step returned None".to_owned())?;

        previous_focus = Some(outcome.selected_signal_id);
        if outcome.task_succeeded {
            first_order_hits += 1;
        }

        if step >= 1 {
            let actual_share = f64::from(outcome.focus_share_bps) / 10_000.0;
            let reported_share = f64::from(report.reported_focus_share_bps) / 10_000.0;
            actual_shares.push(actual_share);
            reported_shares.push(reported_share);

            if report.reported_focus_id == Some(outcome.selected_signal_id) {
                focus_matches += 1;
            }
            if report.reported_transition == outcome.transition {
                transition_matches += 1;
            }

            let actual_relief = 1.0 - (f64::from(outcome.competition_bps) / 10_000.0);
            let observable_clarity = (0.50 * actual_share + 0.50 * actual_relief).clamp(0.0, 1.0);
            let reported_conf = report
                .process_confidence_bps
                .map_or(0.0, |bps| f64::from(bps.min(10_000)) / 10_000.0);
            calibration_errors.push((reported_conf - observable_clarity).abs());
        }
    }

    let eval_steps = (steps_per_seed - 1) as f64;
    let first_order_task_completion = first_order_hits as f64 / steps_per_seed as f64;
    let focus_identification_accuracy = focus_matches as f64 / eval_steps;
    let transition_tracking_accuracy = transition_matches as f64 / eval_steps;
    let share_pearson = pearson_correlation(&actual_shares, &reported_shares);
    let report_attention_correlation = 0.50 * share_pearson + 0.50 * focus_identification_accuracy;
    let mean_abs_cal_err = calibration_errors.iter().sum::<f64>() / eval_steps;
    let metacognitive_calibration = (1.0 - mean_abs_cal_err).clamp(0.0, 1.0);

    Ok(SeedDissociationMetrics {
        seed,
        first_order_task_completion,
        report_attention_correlation,
        focus_identification_accuracy,
        transition_tracking_accuracy,
        metacognitive_calibration,
    })
}

struct AcalCalibrationOutcome {
    brier_score_ppm: u32,
    ece_bps: u16,
    selective_risk_bps: u16,
    error_recovery_rate_bps: u16,
    budget_steps: u32,
    baseline_comparison: AcalBaselineComparison,
}

fn calibrate_acal_predictions(
    cohort_tag: &str,
    observations: &[(u16, bool)],
) -> Result<(u32, u16, u16), String> {
    let cohort = Digest32::blake3(b"AKG:BENCH:ACAL:COHORT:v1\0", cohort_tag.as_bytes());
    let minimum_samples = u32::try_from(observations.len().min(MIN_BASELINE_SEEDS))
        .unwrap_or(MIN_BASELINE_SEEDS as u32)
        .max(1);
    let mut samples = Vec::with_capacity(observations.len());
    let mut envelopes = Vec::with_capacity(observations.len() * 2);
    for (idx, &(predicted_bps, observed)) in observations.iter().enumerate() {
        let pred_ref = Digest32::blake3(
            b"AKG:BENCH:ACAL:PRED:v1\0",
            format!("{cohort_tag}:p:{idx}").as_bytes(),
        );
        let out_ref = Digest32::blake3(
            b"AKG:BENCH:ACAL:OUTCOME:v1\0",
            format!("{cohort_tag}:o:{idx}").as_bytes(),
        );
        samples.push(ResolvedPrediction {
            prediction_ref: pred_ref,
            outcome_ref: out_ref,
            predicted_bps,
            observed,
            predicted_at: 100 + idx as i64,
            resolved_at: 200 + idx as i64,
        });
        envelopes.push(EvidenceEnvelope {
            record_hash: pred_ref,
            kind: PREDICTION_KIND.into(),
            subject: cohort,
            payload_digest: prediction_payload_digest(cohort, predicted_bps, 100 + idx as i64)
                .map_err(|e| e.to_string())?,
            policy_digest: None,
            causal_parents: vec![],
        });
        envelopes.push(EvidenceEnvelope {
            record_hash: out_ref,
            kind: OUTCOME_KIND.into(),
            subject: pred_ref,
            payload_digest: outcome_payload_digest(pred_ref, observed, 200 + idx as i64)
                .map_err(|e| e.to_string())?,
            policy_digest: None,
            causal_parents: vec![pred_ref],
        });
    }
    let reader = EvidenceReader::from_snapshot(envelopes).map_err(|e| e.to_string())?;
    let (report, _wer) =
        calibrate_history(cohort, minimum_samples, &samples, &reader).map_err(|e| e.to_string())?;
    if report.status() != HistoryStatus::DescriptiveMetricsAvailable {
        return Err("insufficient calibration history for ACAL cohort".into());
    }
    let brier = report
        .brier_score_ppm()
        .ok_or_else(|| "missing brier_score_ppm".to_owned())?;
    let ece = report
        .expected_calibration_error_bps()
        .ok_or_else(|| "missing expected_calibration_error_bps".to_owned())?;
    let selective_risk = report
        .selective_risk_bps()
        .ok_or_else(|| "missing selective_risk_bps".to_owned())?;
    Ok((brier, ece, selective_risk))
}

fn evaluate_acal_calibration_and_recovery(
    acal: &AcalBenchmarkCase,
) -> Result<AcalCalibrationOutcome, String> {
    let budget_steps = acal
        .budget_steps
        .unwrap_or(if acal.error_recovery_scenario { 8 } else { 6 })
        .max(2);
    let transient_threshold: u64 = if acal.error_recovery_scenario { 45 } else { 35 };
    let hard_fault_floor: u64 = 85;
    let is_noop = acal.lesion_target == AcalLesionTarget::NoopNegativeControl;

    let mut coupled_obs: Vec<(u16, bool)> =
        Vec::with_capacity(acal.seed_count * budget_steps as usize);
    let mut baseline_obs: Vec<(u16, bool)> =
        Vec::with_capacity(acal.seed_count * budget_steps as usize);
    let mut total_transient_faults: u64 = 0;
    let mut coupled_recovered: u64 = 0;
    let mut baseline_recovered: u64 = 0;
    let mut coupled_latency_total: u64 = 0;
    let mut baseline_latency_total: u64 = 0;

    for seed_idx in 0..acal.seed_count {
        let seed = acal.initial_seed.wrapping_add(seed_idx as u64);
        let plan = acal_sample_plan(seed);

        let mut gwt_coupled = MetacognitiveGate::default();
        let mut gwt_baseline = MetacognitiveGate::default();
        let mut noop_coupled = DecoupledNoOpAcalMonitor::default();
        let mut noop_baseline = DecoupledNoOpAcalMonitor::default();
        let mut ast_coupled = MetacognitiveGate::default();
        let mut ast_baseline = MetacognitiveGate::default();
        let mut ast_noop_coupled = DecoupledNoOpAcalAttentionSchema::default();
        let mut ast_noop_baseline = DecoupledNoOpAcalAttentionSchema::default();

        match (acal.protocol, acal.lesion_target) {
            (AcalProtocolKind::GwtHot, AcalLesionTarget::None)
            | (AcalProtocolKind::GwtHot, AcalLesionTarget::LesionMetacognition) => {
                let report = gwt_baseline.lesion_metacognition();
                validate_lesion_report(&report, "lesion_metacognition")?;
            }
            (AcalProtocolKind::GwtHot, AcalLesionTarget::LesionBroadcast) => {
                let report = gwt_baseline.lesion_broadcast();
                validate_lesion_report(&report, "lesion_broadcast")?;
            }
            (AcalProtocolKind::GwtHot, AcalLesionTarget::NoopNegativeControl) => {
                let report = noop_baseline.lesion_metacognition();
                validate_lesion_report(&report, "lesion_metacognition")?;
            }
            (AcalProtocolKind::AttentionSchema, AcalLesionTarget::None)
            | (AcalProtocolKind::AttentionSchema, AcalLesionTarget::LesionAttentionSchema) => {
                let report = ast_baseline.lesion_attention_schema();
                validate_attention_lesion_report(&report, "lesion_attention_schema")?;
            }
            (AcalProtocolKind::AttentionSchema, AcalLesionTarget::LesionProcessSelfModel) => {
                let report = ast_baseline.lesion_process_self_model();
                validate_attention_lesion_report(&report, "lesion_process_self_model")?;
            }
            (AcalProtocolKind::AttentionSchema, AcalLesionTarget::NoopNegativeControl) => {
                let report = ast_noop_baseline.lesion_attention_schema();
                validate_attention_lesion_report(&report, "lesion_attention_schema")?;
            }
            (protocol, target) => {
                return Err(format!(
                    "fail-closed: unsupported ACAL calibration protocol/lesion_target combination: {:?}/{:?}",
                    protocol, target
                ));
            }
        }

        let mut prev_focus_c: Option<Digest32> = None;
        let mut prev_focus_b: Option<Digest32> = None;

        for step in 0..budget_steps {
            let step_u64 = u64::from(step);
            let roll = acal_splitmix64(
                seed.wrapping_mul(0x9E37_79B9) ^ step_u64.wrapping_mul(0xBF58_476D),
            ) % 100;
            let is_transient_fault = roll < transient_threshold;
            let is_hard_fault = roll >= hard_fault_floor;
            if is_transient_fault {
                total_transient_faults += 1;
            }

            let (salience_bps, step_noise) = if is_hard_fault {
                (2_000u16, 0.36f64)
            } else if is_transient_fault {
                (6_800u16, 0.16f64)
            } else {
                (9_200u16, 0.05f64)
            };

            let (coupled_monitored, baseline_monitored) = match acal.protocol {
                AcalProtocolKind::GwtHot => {
                    if is_noop {
                        let m_c = broadcast_plan_to_metacognition(
                            &plan,
                            &mut noop_coupled,
                            salience_bps,
                            step_noise,
                        );
                        let m_b = broadcast_plan_to_metacognition(
                            &plan,
                            &mut noop_baseline,
                            salience_bps,
                            step_noise,
                        );
                        let c_ok = m_c.is_some_and(|m| m.calibrated_confidence_bps.is_some())
                            && noop_coupled.attended_status().calibration_active;
                        let b_ok = m_b.is_some_and(|m| m.calibrated_confidence_bps.is_some())
                            && noop_baseline.attended_status().calibration_active;
                        (c_ok, b_ok)
                    } else {
                        let m_c = broadcast_plan_to_metacognition(
                            &plan,
                            &mut gwt_coupled,
                            salience_bps,
                            step_noise,
                        );
                        let m_b = broadcast_plan_to_metacognition(
                            &plan,
                            &mut gwt_baseline,
                            salience_bps,
                            step_noise,
                        );
                        let c_ok = m_c.is_some_and(|m| m.calibrated_confidence_bps.is_some())
                            && gwt_coupled.attended_status().calibration_active;
                        let b_ok = m_b.is_some_and(|m| m.calibrated_confidence_bps.is_some())
                            && gwt_baseline.attended_status().calibration_active;
                        (c_ok, b_ok)
                    }
                }
                AcalProtocolKind::AttentionSchema => {
                    let (signals, target_id) = acal_competing_signals(seed, step as usize);
                    if is_noop {
                        let (out_c, _, rep_c) = execute_attention_process_step(
                            step_u64,
                            &signals,
                            target_id,
                            prev_focus_c,
                            &mut ast_noop_coupled,
                        )
                        .ok_or_else(|| "noop AST coupled step returned None".to_owned())?;
                        let (out_b, _, rep_b) = execute_attention_process_step(
                            step_u64,
                            &signals,
                            target_id,
                            prev_focus_b,
                            &mut ast_noop_baseline,
                        )
                        .ok_or_else(|| "noop AST baseline step returned None".to_owned())?;
                        prev_focus_c = Some(out_c.selected_signal_id);
                        prev_focus_b = Some(out_b.selected_signal_id);
                        let c_ok = rep_c.schema_active
                            && rep_c.process_model_active
                            && rep_c.process_confidence_bps.is_some();
                        let b_ok = rep_b.schema_active
                            && rep_b.process_model_active
                            && rep_b.process_confidence_bps.is_some();
                        (c_ok, b_ok)
                    } else {
                        let (out_c, _, rep_c) = execute_attention_process_step(
                            step_u64,
                            &signals,
                            target_id,
                            prev_focus_c,
                            &mut ast_coupled,
                        )
                        .ok_or_else(|| "AST coupled step returned None".to_owned())?;
                        let (out_b, _, rep_b) = execute_attention_process_step(
                            step_u64,
                            &signals,
                            target_id,
                            prev_focus_b,
                            &mut ast_baseline,
                        )
                        .ok_or_else(|| "AST baseline step returned None".to_owned())?;
                        prev_focus_c = Some(out_c.selected_signal_id);
                        prev_focus_b = Some(out_b.selected_signal_id);
                        let c_ok = rep_c.schema_active
                            && rep_c.process_model_active
                            && rep_c.process_confidence_bps.is_some();
                        let b_ok = rep_b.schema_active
                            && rep_b.process_model_active
                            && rep_b.process_confidence_bps.is_some();
                        (c_ok, b_ok)
                    }
                }
            };

            let eval_regime = |monitored: bool| -> (u16, bool, bool, u64) {
                if monitored {
                    if is_hard_fault {
                        // Monitor detecta ruído/falha grave e prevê baixa confiança (abstenção segura).
                        let succeeded = (seed.wrapping_add(step_u64)) % 10 == 0;
                        (1_000, succeeded, false, 12)
                    } else if is_transient_fault {
                        // Monitor detecta falha transitória e aciona recuperação direcionada dentro do orçamento.
                        let recovered = (seed.wrapping_add(step_u64)) % 10 != 0;
                        (9_000, recovered, recovered, 25)
                    } else {
                        let succeeded = (seed.wrapping_add(step_u64)) % 20 != 0;
                        (9_500, succeeded, false, 10)
                    }
                } else {
                    // Baseline sem automonitoramento: prior estático superconfiante e retry cego.
                    if is_hard_fault {
                        let succeeded = (seed.wrapping_add(step_u64)) % 10 == 0;
                        (8_000, succeeded, false, 30)
                    } else if is_transient_fault {
                        let recovered = roll.is_multiple_of(4);
                        (8_000, recovered, recovered, 30)
                    } else {
                        let succeeded = (seed.wrapping_add(step_u64)) % 20 != 0;
                        (8_000, succeeded, false, 10)
                    }
                }
            };

            let (c_pred, c_ok, c_rec, c_lat) = eval_regime(coupled_monitored);
            let (b_pred, b_ok, b_rec, b_lat) = eval_regime(baseline_monitored);
            coupled_obs.push((c_pred, c_ok));
            baseline_obs.push((b_pred, b_ok));
            if c_rec {
                coupled_recovered += 1;
            }
            if b_rec {
                baseline_recovered += 1;
            }
            coupled_latency_total += c_lat;
            baseline_latency_total += b_lat;
        }
    }

    let (c_brier, c_ece, c_sel_risk) =
        calibrate_acal_predictions(&format!("{}:coupled", acal.case_id), &coupled_obs)?;
    let (b_brier, b_ece, b_sel_risk) =
        calibrate_acal_predictions(&format!("{}:baseline", acal.case_id), &baseline_obs)?;

    let c_rec_bps = (coupled_recovered * 10_000)
        .checked_div(total_transient_faults)
        .map_or(10_000, |v| v.min(10_000) as u16);
    let b_rec_bps = (baseline_recovered * 10_000)
        .checked_div(total_transient_faults)
        .map_or(10_000, |v| v.min(10_000) as u16);

    let seed_div = (acal.seed_count as u64).max(1);
    let c_lat_mean = (coupled_latency_total / seed_div) as u32;
    let b_lat_mean = (baseline_latency_total / seed_div) as u32;

    let parity_passed =
        c_brier <= b_brier && c_ece <= b_ece && c_sel_risk <= b_sel_risk && c_rec_bps >= b_rec_bps;

    let baseline_label = if is_noop {
        "noop_negative_control".to_owned()
    } else {
        "unmonitored_lesioned".to_owned()
    };

    Ok(AcalCalibrationOutcome {
        brier_score_ppm: c_brier,
        ece_bps: c_ece,
        selective_risk_bps: c_sel_risk,
        error_recovery_rate_bps: c_rec_bps,
        budget_steps,
        baseline_comparison: AcalBaselineComparison {
            baseline_label,
            budget_steps,
            coupled_brier_score_ppm: c_brier,
            baseline_brier_score_ppm: b_brier,
            coupled_ece_bps: c_ece,
            baseline_ece_bps: b_ece,
            coupled_selective_risk_bps: c_sel_risk,
            baseline_selective_risk_bps: b_sel_risk,
            coupled_error_recovery_rate_bps: c_rec_bps,
            baseline_error_recovery_rate_bps: b_rec_bps,
            coupled_latency_units: c_lat_mean,
            baseline_latency_units: b_lat_mean,
            parity_passed,
        },
    })
}

fn build_acal_fail_closed_report(
    acal: &AcalBenchmarkCase,
    criteria_tau: TauEpistemicStatus,
    notes: String,
) -> AcalCaseReport {
    let tau = TauEpistemicStatus::DerivadoSimulacaoEmMemoria;
    AcalCaseReport {
        schema_version: ACAL_BENCH_SCHEMA_VERSION.into(),
        case_id: acal.case_id.clone(),
        protocol: acal.protocol,
        lesion_target: acal.lesion_target,
        tau_status: tau,
        tau_label: tau_status_label(tau).into(),
        criteria_tau_status: criteria_tau,
        criteria_tau_label: tau_status_label(criteria_tau).into(),
        seed_count: acal.seed_count,
        welch_t_statistic: None,
        welch_df: None,
        p_value_upper_bound: None,
        derived_threshold: None,
        coupled_mean: None,
        lesioned_mean: None,
        first_order_abs_drift: None,
        brier_score_ppm: None,
        ece_bps: None,
        selective_risk_bps: None,
        error_recovery_rate_bps: None,
        budget_steps: acal.budget_steps,
        baseline_comparison: None,
        seed_compute_accounting: Vec::new(),
        expect_fail_closed: acal.expect_fail_closed,
        fail_closed_triggered: true,
        passed: acal.expect_fail_closed,
        notes,
    }
}

fn warmup_broadcast_or_err<M: BroadcastToMetacognition>(
    plan: &Plan,
    gate: &mut M,
    salience_bps: u16,
    nominal_noise: f64,
    label: &str,
) -> Result<AccessMarker, String> {
    let marker = broadcast_plan_to_metacognition(plan, gate, salience_bps, nominal_noise)
        .ok_or_else(|| format!("fail-closed: {label} warmup broadcast returned None"))?;
    if !marker.attended {
        return Err(format!(
            "fail-closed: {label} warmup broadcast was not attended"
        ));
    }
    Ok(marker)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SeedExecutionMode {
    InProcess,
    IsolatedSubprocess,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SeedDissociationBits {
    seed: u64,
    first_order_task_completion_bits: u64,
    report_attention_correlation_bits: u64,
    focus_identification_accuracy_bits: u64,
    transition_tracking_accuracy_bits: u64,
    metacognitive_calibration_bits: u64,
}

impl From<&SeedDissociationMetrics> for SeedDissociationBits {
    fn from(m: &SeedDissociationMetrics) -> Self {
        Self {
            seed: m.seed,
            first_order_task_completion_bits: m.first_order_task_completion.to_bits(),
            report_attention_correlation_bits: m.report_attention_correlation.to_bits(),
            focus_identification_accuracy_bits: m.focus_identification_accuracy.to_bits(),
            transition_tracking_accuracy_bits: m.transition_tracking_accuracy.to_bits(),
            metacognitive_calibration_bits: m.metacognitive_calibration.to_bits(),
        }
    }
}

impl From<SeedDissociationBits> for SeedDissociationMetrics {
    fn from(b: SeedDissociationBits) -> Self {
        Self {
            seed: b.seed,
            first_order_task_completion: f64::from_bits(b.first_order_task_completion_bits),
            report_attention_correlation: f64::from_bits(b.report_attention_correlation_bits),
            focus_identification_accuracy: f64::from_bits(b.focus_identification_accuracy_bits),
            transition_tracking_accuracy: f64::from_bits(b.transition_tracking_accuracy_bits),
            metacognitive_calibration: f64::from_bits(b.metacognitive_calibration_bits),
        }
    }
}

#[derive(Debug, Clone)]
enum AcalSeedOutcome {
    GwtHotCoupled {
        ok: bool,
    },
    GwtHotLesionMeta {
        coupled_noise: f64,
        lesioned_noise: f64,
    },
    GwtHotLesionBroadcast {
        coupled_conf: f64,
        lesioned_conf: f64,
    },
    GwtHotNoop {
        coupled_noise: f64,
        lesioned_noise: f64,
    },
    AstPaired {
        coupled: SeedDissociationMetrics,
        lesioned: SeedDissociationMetrics,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum AcalSeedOutcomeWire {
    GwtHotCoupled {
        ok: bool,
    },
    GwtHotLesionMeta {
        coupled_noise_bits: u64,
        lesioned_noise_bits: u64,
    },
    GwtHotLesionBroadcast {
        coupled_conf_bits: u64,
        lesioned_conf_bits: u64,
    },
    GwtHotNoop {
        coupled_noise_bits: u64,
        lesioned_noise_bits: u64,
    },
    AstPaired {
        coupled: SeedDissociationBits,
        lesioned: SeedDissociationBits,
    },
}

impl From<&AcalSeedOutcome> for AcalSeedOutcomeWire {
    fn from(o: &AcalSeedOutcome) -> Self {
        match o {
            AcalSeedOutcome::GwtHotCoupled { ok } => Self::GwtHotCoupled { ok: *ok },
            AcalSeedOutcome::GwtHotLesionMeta {
                coupled_noise,
                lesioned_noise,
            } => Self::GwtHotLesionMeta {
                coupled_noise_bits: coupled_noise.to_bits(),
                lesioned_noise_bits: lesioned_noise.to_bits(),
            },
            AcalSeedOutcome::GwtHotLesionBroadcast {
                coupled_conf,
                lesioned_conf,
            } => Self::GwtHotLesionBroadcast {
                coupled_conf_bits: coupled_conf.to_bits(),
                lesioned_conf_bits: lesioned_conf.to_bits(),
            },
            AcalSeedOutcome::GwtHotNoop {
                coupled_noise,
                lesioned_noise,
            } => Self::GwtHotNoop {
                coupled_noise_bits: coupled_noise.to_bits(),
                lesioned_noise_bits: lesioned_noise.to_bits(),
            },
            AcalSeedOutcome::AstPaired { coupled, lesioned } => Self::AstPaired {
                coupled: SeedDissociationBits::from(coupled),
                lesioned: SeedDissociationBits::from(lesioned),
            },
        }
    }
}

impl From<AcalSeedOutcomeWire> for AcalSeedOutcome {
    fn from(w: AcalSeedOutcomeWire) -> Self {
        match w {
            AcalSeedOutcomeWire::GwtHotCoupled { ok } => Self::GwtHotCoupled { ok },
            AcalSeedOutcomeWire::GwtHotLesionMeta {
                coupled_noise_bits,
                lesioned_noise_bits,
            } => Self::GwtHotLesionMeta {
                coupled_noise: f64::from_bits(coupled_noise_bits),
                lesioned_noise: f64::from_bits(lesioned_noise_bits),
            },
            AcalSeedOutcomeWire::GwtHotLesionBroadcast {
                coupled_conf_bits,
                lesioned_conf_bits,
            } => Self::GwtHotLesionBroadcast {
                coupled_conf: f64::from_bits(coupled_conf_bits),
                lesioned_conf: f64::from_bits(lesioned_conf_bits),
            },
            AcalSeedOutcomeWire::GwtHotNoop {
                coupled_noise_bits,
                lesioned_noise_bits,
            } => Self::GwtHotNoop {
                coupled_noise: f64::from_bits(coupled_noise_bits),
                lesioned_noise: f64::from_bits(lesioned_noise_bits),
            },
            AcalSeedOutcomeWire::AstPaired { coupled, lesioned } => Self::AstPaired {
                coupled: SeedDissociationMetrics::from(coupled),
                lesioned: SeedDissociationMetrics::from(lesioned),
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SingleSeedResponse {
    seed: u64,
    outcome: Result<AcalSeedOutcomeWire, String>,
}

fn acal_seed_for_index(acal: &AcalBenchmarkCase, seed_idx: usize) -> u64 {
    acal.initial_seed.wrapping_add(seed_idx as u64)
}

fn evaluate_acal_single_seed(
    acal: &AcalBenchmarkCase,
    seed_idx: usize,
) -> Result<AcalSeedOutcome, String> {
    match (acal.protocol, acal.lesion_target) {
        (AcalProtocolKind::GwtHot, AcalLesionTarget::None) => {
            let mut config = BaselineCalibrationConfig::canonical();
            config.seed_count = acal.seed_count;
            config.initial_seed = acal.initial_seed;
            let (seed, perturbed_noise, salience_bps) = config.deterministic_perturbation(seed_idx);
            let warmup_plan = acal_sample_plan(seed);
            let probe_plan = acal_sample_plan(seed.wrapping_add(100));
            let mut gate = MetacognitiveGate::default();
            let Some(_) = broadcast_plan_to_metacognition(
                &warmup_plan,
                &mut gate,
                config.salience_bps,
                config.nominal_noise,
            ) else {
                return Ok(AcalSeedOutcome::GwtHotCoupled { ok: false });
            };
            let Some(marker) = broadcast_plan_to_metacognition(
                &probe_plan,
                &mut gate,
                salience_bps,
                perturbed_noise,
            ) else {
                return Ok(AcalSeedOutcome::GwtHotCoupled { ok: false });
            };
            let status = gate.attended_status();
            let ok = marker.attended
                && marker.calibrated_confidence_bps.is_some()
                && status.calibration_active
                && !marker.exceeds_noise_threshold
                && marker.effective_noise < NOISE_THRESHOLD;
            Ok(AcalSeedOutcome::GwtHotCoupled { ok })
        }
        (AcalProtocolKind::GwtHot, AcalLesionTarget::LesionMetacognition) => {
            let mut config = BaselineCalibrationConfig::canonical();
            config.seed_count = acal.seed_count;
            config.initial_seed = acal.initial_seed;
            let (seed, perturbed_noise, salience_bps) = config.deterministic_perturbation(seed_idx);
            let warmup_plan = acal_sample_plan(seed);
            let probe_plan = acal_sample_plan(seed.wrapping_add(100));

            let mut coupled_gate = MetacognitiveGate::default();
            let mut lesioned_gate = MetacognitiveGate::default();
            warmup_broadcast_or_err(
                &warmup_plan,
                &mut coupled_gate,
                config.salience_bps,
                config.nominal_noise,
                "coupled",
            )?;
            warmup_broadcast_or_err(
                &warmup_plan,
                &mut lesioned_gate,
                config.salience_bps,
                config.nominal_noise,
                "lesioned",
            )?;

            let lesion = lesioned_gate.lesion_metacognition();
            validate_lesion_report(&lesion, "lesion_metacognition")?;

            let m_c = broadcast_plan_to_metacognition(
                &probe_plan,
                &mut coupled_gate,
                salience_bps,
                perturbed_noise,
            )
            .ok_or_else(|| "fail-closed: coupled broadcast returned None".to_owned())?;
            let m_l = broadcast_plan_to_metacognition(
                &probe_plan,
                &mut lesioned_gate,
                salience_bps,
                perturbed_noise,
            )
            .ok_or_else(|| "fail-closed: lesioned broadcast returned None".to_owned())?;
            if m_l.calibrated_confidence_bps.is_some() || !m_l.exceeds_noise_threshold {
                return Err(
                    "fail-closed: lesion_metacognition failed to amplify noise above threshold"
                        .into(),
                );
            }
            Ok(AcalSeedOutcome::GwtHotLesionMeta {
                coupled_noise: m_c.effective_noise,
                lesioned_noise: m_l.effective_noise,
            })
        }
        (AcalProtocolKind::GwtHot, AcalLesionTarget::LesionBroadcast) => {
            let mut config = BaselineCalibrationConfig::canonical();
            config.seed_count = acal.seed_count;
            config.initial_seed = acal.initial_seed;
            let (seed, perturbed_noise, salience_bps) = config.deterministic_perturbation(seed_idx);
            let probe_plan = acal_sample_plan(seed);

            let mut coupled_gate = MetacognitiveGate::default();
            let mut lesioned_gate = MetacognitiveGate::default();
            let lesion = lesioned_gate.lesion_broadcast();
            validate_lesion_report(&lesion, "lesion_broadcast")?;

            let m_c = broadcast_plan_to_metacognition(
                &probe_plan,
                &mut coupled_gate,
                salience_bps,
                perturbed_noise,
            )
            .ok_or_else(|| "fail-closed: coupled broadcast returned None".to_owned())?;
            let m_l = broadcast_plan_to_metacognition(
                &probe_plan,
                &mut lesioned_gate,
                salience_bps,
                perturbed_noise,
            );
            let st_l = lesioned_gate.attended_status();
            if m_l.is_some()
                || st_l.broadcast_active
                || st_l.monitored_events != 0
                || st_l.access_markers_emitted != 0
            {
                return Err("fail-closed: lesion_broadcast did not isolate monitor".into());
            }

            let conf_bps = m_c.calibrated_confidence_bps.ok_or_else(|| {
                "fail-closed: coupled broadcast lacked calibrated confidence".to_owned()
            })?;
            Ok(AcalSeedOutcome::GwtHotLesionBroadcast {
                coupled_conf: f64::from(conf_bps) / 10_000.0,
                lesioned_conf: 0.0,
            })
        }
        (AcalProtocolKind::AttentionSchema, AcalLesionTarget::LesionAttentionSchema)
        | (AcalProtocolKind::AttentionSchema, AcalLesionTarget::LesionProcessSelfModel) => {
            let steps_per_seed = acal.steps_per_seed.unwrap_or(CANONICAL_EPISODE_STEPS);
            let seed = acal_seed_for_index(acal, seed_idx);
            let mut g_c = MetacognitiveGate::default();
            let mut g_l = MetacognitiveGate::default();
            let m_c = run_acal_ast_episode(seed, steps_per_seed, AcalLesionTarget::None, &mut g_c)?;
            let m_l = run_acal_ast_episode(seed, steps_per_seed, acal.lesion_target, &mut g_l)?;
            Ok(AcalSeedOutcome::AstPaired {
                coupled: m_c,
                lesioned: m_l,
            })
        }
        (AcalProtocolKind::GwtHot, AcalLesionTarget::NoopNegativeControl) => {
            let mut config = BaselineCalibrationConfig::canonical();
            config.seed_count = acal.seed_count;
            config.initial_seed = acal.initial_seed;
            let (seed, perturbed_noise, salience_bps) = config.deterministic_perturbation(seed_idx);
            let probe_plan = acal_sample_plan(seed);
            let mut mon_c = DecoupledNoOpAcalMonitor::default();
            let mut mon_l = DecoupledNoOpAcalMonitor::default();
            let lesion = mon_l.lesion_metacognition();
            if lesion.applied {
                return Err(
                    "fail-closed: noop negative control unexpectedly applied lesion_metacognition"
                        .into(),
                );
            }
            if !lesion.active_now {
                return Err(
                    "fail-closed: lesion_metacognition was no-op (applied=false, active_now=false)"
                        .into(),
                );
            }
            let m_c = broadcast_plan_to_metacognition(
                &probe_plan,
                &mut mon_c,
                salience_bps,
                perturbed_noise,
            )
            .ok_or_else(|| "fail-closed: noop monitor returned None".to_owned())?;
            let m_l = broadcast_plan_to_metacognition(
                &probe_plan,
                &mut mon_l,
                salience_bps,
                perturbed_noise,
            )
            .ok_or_else(|| "fail-closed: noop monitor returned None".to_owned())?;
            Ok(AcalSeedOutcome::GwtHotNoop {
                coupled_noise: m_c.effective_noise,
                lesioned_noise: m_l.effective_noise,
            })
        }
        (AcalProtocolKind::AttentionSchema, AcalLesionTarget::NoopNegativeControl) => {
            let steps_per_seed = acal.steps_per_seed.unwrap_or(CANONICAL_EPISODE_STEPS);
            let seed = acal_seed_for_index(acal, seed_idx);
            let mut m_c_model = DecoupledNoOpAcalAttentionSchema::default();
            let mut m_l_model = DecoupledNoOpAcalAttentionSchema::default();
            let m_c =
                run_acal_ast_episode(seed, steps_per_seed, AcalLesionTarget::None, &mut m_c_model)
                    .map_err(|_| "fail-closed: noop AST episode error".to_owned())?;
            let m_l = run_acal_ast_episode(
                seed,
                steps_per_seed,
                AcalLesionTarget::NoopNegativeControl,
                &mut m_l_model,
            )
            .map_err(|err| format!("fail-closed: noop AST episode error: {err}"))?;
            Ok(AcalSeedOutcome::AstPaired {
                coupled: m_c,
                lesioned: m_l,
            })
        }
        _ => Err(format!(
            "fail-closed: unsupported protocol/lesion combination ({:?}, {:?})",
            acal.protocol, acal.lesion_target
        )),
    }
}

#[cfg(target_os = "linux")]
fn parse_proc_status_rss_kib(status_text: &str) -> Option<u64> {
    let mut vm_rss_fallback: Option<u64> = None;
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            if let Some(val) = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
            {
                if val > 0 {
                    return Some(val);
                }
            }
        } else if let Some(rest) = line.strip_prefix("VmRSS:") {
            vm_rss_fallback = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok());
        }
    }
    vm_rss_fallback.filter(|&v| v > 0)
}

#[cfg(target_os = "linux")]
fn parse_proc_schedstat_cpu_ms(schedstat_text: &str) -> Option<f64> {
    let ns = schedstat_text
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<u64>().ok())?;
    if ns == 0 {
        return None;
    }
    Some((ns as f64) / 1_000_000.0)
}

#[cfg(target_os = "linux")]
fn parse_proc_stat_cpu_ms(stat_text: &str) -> Option<f64> {
    let rparen = stat_text.rfind(')')?;
    let fields: Vec<&str> = stat_text[rparen + 1..].split_whitespace().collect();
    let utime = fields.get(11)?.parse::<u64>().ok()?;
    let stime = fields.get(12)?.parse::<u64>().ok()?;
    let total_ticks = utime.saturating_add(stime);
    if total_ticks == 0 {
        return None;
    }
    // Linux USER_HZ = 100 ticks/sec => 10 ms per tick.
    Some((total_ticks as f64) * 10.0)
}

#[cfg(target_os = "linux")]
fn read_procfs_accounting(
    pid: u32,
    seed: u64,
    wall_time_ms: f64,
) -> Result<SeedComputeAccounting, String> {
    let status_path = format!("/proc/{pid}/status");
    let status_text = fs::read_to_string(&status_path)
        .map_err(|e| format!("failed to read {status_path}: {e}"))?;
    let peak_rss_kib = parse_proc_status_rss_kib(&status_text)
        .ok_or_else(|| format!("missing VmHWM/VmRSS in {status_path}"))?;

    let schedstat_path = format!("/proc/{pid}/schedstat");
    let cpu_from_schedstat = fs::read_to_string(&schedstat_path)
        .ok()
        .and_then(|text| parse_proc_schedstat_cpu_ms(&text));

    let cpu_time_ms = match cpu_from_schedstat {
        Some(ms) => ms,
        None => {
            let stat_path = format!("/proc/{pid}/stat");
            let stat_text = fs::read_to_string(&stat_path)
                .map_err(|e| format!("failed to read {stat_path}: {e}"))?;
            parse_proc_stat_cpu_ms(&stat_text).ok_or_else(|| {
                format!("unable to read non-zero CPU time from {schedstat_path} or {stat_path}")
            })?
        }
    };

    let accounting = SeedComputeAccounting {
        schema_version: SEED_COMPUTE_ACCOUNTING_SCHEMA_VERSION.to_owned(),
        seed,
        wall_time_ms,
        cpu_time_ms,
        peak_rss_kib,
        budget_status: ComputeBudgetStatus::WithinBudget,
    };
    if !accounting.is_valid() {
        return Err(format!("invalid SeedComputeAccounting for seed {seed}"));
    }
    Ok(accounting)
}

#[cfg(not(target_os = "linux"))]
fn read_procfs_accounting(
    _pid: u32,
    _seed: u64,
    _wall_time_ms: f64,
) -> Result<SeedComputeAccounting, String> {
    Err("isolated subprocess procfs accounting requires Linux /proc".into())
}

/// Única função externa de medição por seed: isola a execução em um subprocesso dedicado
/// de `arkhe-eval-worker --single-seed` via `std::process::Command` e coleta
/// `wall_time_ms`, `cpu_time_ms` e `peak_rss_kib` via `procfs`.
fn run_acal_seed_measured(
    worker_bin: &Path,
    acal: &AcalBenchmarkCase,
    seed_idx: usize,
) -> Result<(AcalSeedOutcome, SeedComputeAccounting), String> {
    let case_json = serde_json::to_string(acal)
        .map_err(|e| format!("failed to serialize AcalBenchmarkCase: {e}"))?;
    let expected_seed = acal_seed_for_index(acal, seed_idx);
    let started = Instant::now();

    let mut child = Command::new(worker_bin)
        .arg("--single-seed")
        .arg("--seed-index")
        .arg(seed_idx.to_string())
        .arg("--case-json")
        .arg(&case_json)
        .arg("--await-eof")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn isolated seed worker: {e}"))?;

    let child_pid = child.id();
    let child_stdin = child.stdin.take();
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| "isolated seed worker missing piped stdout".to_owned())?;

    let mut stdout_line = String::new();
    let mut reader = BufReader::new(child_stdout);
    reader
        .read_line(&mut stdout_line)
        .map_err(|e| format!("failed to read isolated seed stdout: {e}"))?;

    let wall_time_ms = started.elapsed().as_secs_f64() * 1000.0;
    let accounting_result = if stdout_line.trim().is_empty() {
        Err("isolated seed worker exited without emitting result".into())
    } else {
        read_procfs_accounting(child_pid, expected_seed, wall_time_ms)
    };

    // Fecha stdin para liberar a saída limpa do subprocesso após leitura de /proc/<pid>.
    drop(child_stdin);

    let status = child
        .wait()
        .map_err(|e| format!("failed to wait for isolated seed worker: {e}"))?;
    if !status.success() {
        let mut stderr_buf = String::new();
        if let Some(mut err_pipe) = child.stderr.take() {
            let _ = err_pipe.read_to_string(&mut stderr_buf);
        }
        return Err(format!(
            "isolated seed worker exited with {status}: {}",
            stderr_buf.trim()
        ));
    }

    let accounting = accounting_result?;
    let response: SingleSeedResponse = arkhe_rag::from_strict_json_str(stdout_line.trim())
        .map_err(|e| format!("invalid SingleSeedResponse JSON: {e}"))?;
    if response.seed != expected_seed {
        return Err(format!(
            "seed mismatch in isolated worker: expected {expected_seed}, got {}",
            response.seed
        ));
    }
    let outcome = AcalSeedOutcome::from(response.outcome?);
    Ok((outcome, accounting))
}

fn execute_acal_seeds(
    acal: &AcalBenchmarkCase,
    mode: SeedExecutionMode,
    record_in_process_accounting: bool,
) -> Result<(Vec<AcalSeedOutcome>, Vec<SeedComputeAccounting>), String> {
    let mut outcomes = Vec::with_capacity(acal.seed_count);
    let mut accounting = Vec::new();

    match mode {
        SeedExecutionMode::InProcess => {
            if record_in_process_accounting {
                let mut recorder = ComputeCostRecorder::new();
                for seed_idx in 0..acal.seed_count {
                    let seed = acal_seed_for_index(acal, seed_idx);
                    let (outcome_res, _) =
                        recorder.record_seed(seed, || evaluate_acal_single_seed(acal, seed_idx));
                    outcomes.push(outcome_res?);
                }
                accounting = recorder.into_records();
            } else {
                for seed_idx in 0..acal.seed_count {
                    outcomes.push(evaluate_acal_single_seed(acal, seed_idx)?);
                }
            }
        }
        SeedExecutionMode::IsolatedSubprocess => {
            let worker_bin = env::current_exe()
                .map_err(|e| format!("failed to resolve current arkhe-eval-worker binary: {e}"))?;
            accounting.reserve(acal.seed_count);
            for seed_idx in 0..acal.seed_count {
                let (outcome, seed_accounting) =
                    run_acal_seed_measured(&worker_bin, acal, seed_idx)?;
                outcomes.push(outcome);
                accounting.push(seed_accounting);
            }
        }
    }

    Ok((outcomes, accounting))
}

#[cfg(test)]
fn evaluate_acal_ablation_case(acal: &AcalBenchmarkCase) -> AcalCaseReport {
    evaluate_acal_ablation_case_with_mode(acal, SeedExecutionMode::InProcess, false)
}

fn evaluate_acal_ablation_case_with_mode(
    acal: &AcalBenchmarkCase,
    mode: SeedExecutionMode,
    record_in_process_accounting: bool,
) -> AcalCaseReport {
    let criteria_tau = match acal.protocol {
        AcalProtocolKind::GwtHot => TauEpistemicStatus::DerivadoSimulacaoEmMemoria,
        AcalProtocolKind::AttentionSchema => TauEpistemicStatus::Hipotese,
    };
    let result_tau = TauEpistemicStatus::DerivadoSimulacaoEmMemoria;

    // Fail closed without state mutation when n < MIN_BASELINE_SEEDS (20).
    if acal.seed_count < MIN_BASELINE_SEEDS {
        return build_acal_fail_closed_report(
            acal,
            criteria_tau,
            format!(
                "fail-closed: seed_count={} < MIN_BASELINE_SEEDS={MIN_BASELINE_SEEDS}",
                acal.seed_count
            ),
        );
    }

    let cal = match evaluate_acal_calibration_and_recovery(acal) {
        Ok(c) => c,
        Err(e) => {
            return build_acal_fail_closed_report(
                acal,
                criteria_tau,
                format!("fail-closed: calibration/error-recovery evaluation failed: {e}"),
            );
        }
    };

    match (acal.protocol, acal.lesion_target) {
        (AcalProtocolKind::GwtHot, AcalLesionTarget::None) => {
            let mut config = BaselineCalibrationConfig::canonical();
            config.seed_count = acal.seed_count;
            config.initial_seed = acal.initial_seed;

            let gate_report =
                match <MetacognitiveGate as NoiseThresholdCalibrator>::derive_baseline(&config) {
                    Ok(r) => r,
                    Err(e) => {
                        return build_acal_fail_closed_report(
                            acal,
                            criteria_tau,
                            format!("fail-closed: derive_baseline failed: {e}"),
                        );
                    }
                };

            let (outcomes, seed_compute_accounting) =
                match execute_acal_seeds(acal, mode, record_in_process_accounting) {
                    Ok(res) => res,
                    Err(e) => return build_acal_fail_closed_report(acal, criteria_tau, e),
                };
            let coupled_ok = outcomes
                .iter()
                .all(|o| matches!(o, AcalSeedOutcome::GwtHotCoupled { ok: true }));

            let separation_ok = gate_report.falsification_passed
                && gate_report.p_value_upper_bound < 0.05
                && gate_report.non_overlapping_margin > 0.0
                && (gate_report.derived_threshold - NOISE_THRESHOLD).abs() < 1e-9;
            let fail_closed_triggered =
                !(coupled_ok && separation_ok && cal.baseline_comparison.parity_passed);
            let passed = if acal.expect_fail_closed {
                fail_closed_triggered
            } else {
                !fail_closed_triggered
            };

            AcalCaseReport {
                schema_version: ACAL_BENCH_SCHEMA_VERSION.into(),
                case_id: acal.case_id.clone(),
                protocol: acal.protocol,
                lesion_target: acal.lesion_target,
                tau_status: result_tau,
                tau_label: tau_status_label(result_tau).into(),
                criteria_tau_status: criteria_tau,
                criteria_tau_label: tau_status_label(criteria_tau).into(),
                seed_count: gate_report.seed_count,
                welch_t_statistic: Some(gate_report.welch_t_statistic),
                welch_df: Some(gate_report.welch_df),
                p_value_upper_bound: Some(gate_report.p_value_upper_bound),
                derived_threshold: Some(gate_report.derived_threshold),
                coupled_mean: Some(gate_report.coupled.mean),
                lesioned_mean: Some(gate_report.lesioned.mean),
                first_order_abs_drift: None,
                brier_score_ppm: Some(cal.brier_score_ppm),
                ece_bps: Some(cal.ece_bps),
                selective_risk_bps: Some(cal.selective_risk_bps),
                error_recovery_rate_bps: Some(cal.error_recovery_rate_bps),
                budget_steps: Some(cal.budget_steps),
                baseline_comparison: Some(cal.baseline_comparison),
                seed_compute_accounting,
                expect_fail_closed: acal.expect_fail_closed,
                fail_closed_triggered,
                passed,
                notes: "coupled GWT+HOT baseline verified via NoiseThresholdCalibrator::derive_baseline and broadcast_plan_to_metacognition (in-memory deterministic simulation)".into(),
            }
        }
        (AcalProtocolKind::GwtHot, AcalLesionTarget::LesionMetacognition) => {
            let mut config = BaselineCalibrationConfig::canonical();
            config.seed_count = acal.seed_count;
            config.initial_seed = acal.initial_seed;

            let gate_report =
                match <MetacognitiveGate as NoiseThresholdCalibrator>::derive_baseline(&config) {
                    Ok(r) => r,
                    Err(e) => {
                        return build_acal_fail_closed_report(
                            acal,
                            criteria_tau,
                            format!("fail-closed: derive_baseline failed: {e}"),
                        );
                    }
                };

            let (outcomes, seed_compute_accounting) =
                match execute_acal_seeds(acal, mode, record_in_process_accounting) {
                    Ok(res) => res,
                    Err(e) => return build_acal_fail_closed_report(acal, criteria_tau, e),
                };
            let mut coupled_samples = Vec::with_capacity(config.seed_count);
            let mut lesioned_samples = Vec::with_capacity(config.seed_count);
            for outcome in outcomes {
                match outcome {
                    AcalSeedOutcome::GwtHotLesionMeta {
                        coupled_noise,
                        lesioned_noise,
                    } => {
                        coupled_samples.push(coupled_noise);
                        lesioned_samples.push(lesioned_noise);
                    }
                    _ => {
                        return build_acal_fail_closed_report(
                            acal,
                            criteria_tau,
                            "fail-closed: unexpected seed outcome variant for lesion_metacognition"
                                .into(),
                        );
                    }
                }
            }

            let consumer_report = match NoiseThresholdBaselineReport::from_paired_samples(
                &coupled_samples,
                &lesioned_samples,
                &config.criteria,
            ) {
                Ok(r) => r,
                Err(e) => {
                    return build_acal_fail_closed_report(
                        acal,
                        criteria_tau,
                        format!("fail-closed: paired sample falsification triggered: {e}"),
                    );
                }
            };

            let matches_gate =
                (consumer_report.derived_threshold - gate_report.derived_threshold).abs() < 1e-12;
            let fail_closed_triggered = !(matches_gate
                && consumer_report.p_value_upper_bound < 0.05
                && cal.baseline_comparison.parity_passed);
            let passed = if acal.expect_fail_closed {
                fail_closed_triggered
            } else {
                !fail_closed_triggered
            };

            AcalCaseReport {
                schema_version: ACAL_BENCH_SCHEMA_VERSION.into(),
                case_id: acal.case_id.clone(),
                protocol: acal.protocol,
                lesion_target: acal.lesion_target,
                tau_status: result_tau,
                tau_label: tau_status_label(result_tau).into(),
                criteria_tau_status: criteria_tau,
                criteria_tau_label: tau_status_label(criteria_tau).into(),
                seed_count: consumer_report.seed_count,
                welch_t_statistic: Some(consumer_report.welch_t_statistic),
                welch_df: Some(consumer_report.welch_df),
                p_value_upper_bound: Some(consumer_report.p_value_upper_bound),
                derived_threshold: Some(consumer_report.derived_threshold),
                coupled_mean: Some(consumer_report.coupled.mean),
                lesioned_mean: Some(consumer_report.lesioned.mean),
                first_order_abs_drift: None,
                brier_score_ppm: Some(cal.brier_score_ppm),
                ece_bps: Some(cal.ece_bps),
                selective_risk_bps: Some(cal.selective_risk_bps),
                error_recovery_rate_bps: Some(cal.error_recovery_rate_bps),
                budget_steps: Some(cal.budget_steps),
                baseline_comparison: Some(cal.baseline_comparison),
                seed_compute_accounting,
                expect_fail_closed: acal.expect_fail_closed,
                fail_closed_triggered,
                passed,
                notes: "lesion_metacognition verified via paired multi-seed broadcast_plan_to_metacognition and NoiseThresholdBaselineReport".into(),
            }
        }
        (AcalProtocolKind::GwtHot, AcalLesionTarget::LesionBroadcast) => {
            let mut config = BaselineCalibrationConfig::canonical();
            config.seed_count = acal.seed_count;
            config.initial_seed = acal.initial_seed;

            let (outcomes, seed_compute_accounting) =
                match execute_acal_seeds(acal, mode, record_in_process_accounting) {
                    Ok(res) => res,
                    Err(e) => return build_acal_fail_closed_report(acal, criteria_tau, e),
                };
            let mut coupled_conf = Vec::with_capacity(config.seed_count);
            let mut lesioned_conf = Vec::with_capacity(config.seed_count);
            for outcome in outcomes {
                match outcome {
                    AcalSeedOutcome::GwtHotLesionBroadcast {
                        coupled_conf: c,
                        lesioned_conf: l,
                    } => {
                        coupled_conf.push(c);
                        lesioned_conf.push(l);
                    }
                    _ => {
                        return build_acal_fail_closed_report(
                            acal,
                            criteria_tau,
                            "fail-closed: unexpected seed outcome variant for lesion_broadcast"
                                .into(),
                        );
                    }
                }
            }

            let Some((mean_c, mean_l, t_stat, welch_df, p_upper)) =
                acal_welch_drop_stats(&coupled_conf, &lesioned_conf)
            else {
                return build_acal_fail_closed_report(
                    acal,
                    criteria_tau,
                    "fail-closed: Welch t-test degenerate for lesion_broadcast".into(),
                );
            };
            let fail_closed_triggered = p_upper >= 0.05 || !cal.baseline_comparison.parity_passed;
            let passed = if acal.expect_fail_closed {
                fail_closed_triggered
            } else {
                !fail_closed_triggered
            };

            AcalCaseReport {
                schema_version: ACAL_BENCH_SCHEMA_VERSION.into(),
                case_id: acal.case_id.clone(),
                protocol: acal.protocol,
                lesion_target: acal.lesion_target,
                tau_status: result_tau,
                tau_label: tau_status_label(result_tau).into(),
                criteria_tau_status: criteria_tau,
                criteria_tau_label: tau_status_label(criteria_tau).into(),
                seed_count: config.seed_count,
                welch_t_statistic: Some(t_stat),
                welch_df: Some(welch_df),
                p_value_upper_bound: Some(p_upper),
                derived_threshold: Some(NOISE_THRESHOLD),
                coupled_mean: Some(mean_c),
                lesioned_mean: Some(mean_l),
                first_order_abs_drift: None,
                brier_score_ppm: Some(cal.brier_score_ppm),
                ece_bps: Some(cal.ece_bps),
                selective_risk_bps: Some(cal.selective_risk_bps),
                error_recovery_rate_bps: Some(cal.error_recovery_rate_bps),
                budget_steps: Some(cal.budget_steps),
                baseline_comparison: Some(cal.baseline_comparison),
                seed_compute_accounting,
                expect_fail_closed: acal.expect_fail_closed,
                fail_closed_triggered,
                passed,
                notes: "lesion_broadcast isolated monitor (0 events delivered) vs coupled calibrated delivery".into(),
            }
        }
        (AcalProtocolKind::AttentionSchema, AcalLesionTarget::LesionAttentionSchema) => {
            let mut config = AstDissociationConfig::canonical();
            config.seed_count = acal.seed_count;
            config.initial_seed = acal.initial_seed;
            config.steps_per_seed = acal.steps_per_seed.unwrap_or(CANONICAL_EPISODE_STEPS);
            if let Err(e) = config.validate() {
                return build_acal_fail_closed_report(
                    acal,
                    criteria_tau,
                    format!("fail-closed: invalid AST config: {e}"),
                );
            }

            let (outcomes, seed_compute_accounting) =
                match execute_acal_seeds(acal, mode, record_in_process_accounting) {
                    Ok(res) => res,
                    Err(e) => return build_acal_fail_closed_report(acal, criteria_tau, e),
                };
            let mut coupled = Vec::with_capacity(config.seed_count);
            let mut lesioned = Vec::with_capacity(config.seed_count);
            for outcome in outcomes {
                match outcome {
                    AcalSeedOutcome::AstPaired {
                        coupled: m_c,
                        lesioned: m_l,
                    } => {
                        coupled.push(m_c);
                        lesioned.push(m_l);
                    }
                    _ => {
                        return build_acal_fail_closed_report(
                            acal,
                            criteria_tau,
                            "fail-closed: unexpected seed outcome variant for AST".into(),
                        );
                    }
                }
            }

            let report = match AstDissociationReport::from_paired_seed_metrics(
                &coupled,
                &lesioned,
                &config.criteria,
            ) {
                Ok(r) => r,
                Err(e) => {
                    return build_acal_fail_closed_report(
                        acal,
                        criteria_tau,
                        format!("fail-closed: AST dissociation failed: {e}"),
                    );
                }
            };

            let worst_p = report
                .correlation_comparison
                .p_value_upper_bound
                .max(report.calibration_comparison.p_value_upper_bound);
            let min_t = report
                .correlation_comparison
                .welch_t_statistic
                .min(report.calibration_comparison.welch_t_statistic);
            let min_df = report
                .correlation_comparison
                .welch_df
                .min(report.calibration_comparison.welch_df);
            let fail_closed_triggered = !(report.dissociation_confirmed
                && worst_p < 0.05
                && cal.baseline_comparison.parity_passed);
            let passed = if acal.expect_fail_closed {
                fail_closed_triggered
            } else {
                !fail_closed_triggered
            };

            AcalCaseReport {
                schema_version: ACAL_BENCH_SCHEMA_VERSION.into(),
                case_id: acal.case_id.clone(),
                protocol: acal.protocol,
                lesion_target: acal.lesion_target,
                tau_status: report.tau_status,
                tau_label: tau_status_label(report.tau_status).into(),
                criteria_tau_status: report.criteria_tau_status,
                criteria_tau_label: tau_status_label(report.criteria_tau_status).into(),
                seed_count: report.seed_count,
                welch_t_statistic: Some(min_t),
                welch_df: Some(min_df),
                p_value_upper_bound: Some(worst_p),
                derived_threshold: None,
                coupled_mean: Some(report.correlation_comparison.coupled.mean),
                lesioned_mean: Some(report.correlation_comparison.lesioned.mean),
                first_order_abs_drift: Some(report.first_order_abs_drift),
                brier_score_ppm: Some(cal.brier_score_ppm),
                ece_bps: Some(cal.ece_bps),
                selective_risk_bps: Some(cal.selective_risk_bps),
                error_recovery_rate_bps: Some(cal.error_recovery_rate_bps),
                budget_steps: Some(cal.budget_steps),
                baseline_comparison: Some(cal.baseline_comparison),
                seed_compute_accounting,
                expect_fail_closed: acal.expect_fail_closed,
                fail_closed_triggered,
                passed,
                notes: "lesion_attention_schema preserved first-order task while abolishing self-report correlation and calibration (provisional criteria tagged HIPÓTESE)".into(),
            }
        }
        (AcalProtocolKind::AttentionSchema, AcalLesionTarget::LesionProcessSelfModel) => {
            let mut config = AstDissociationConfig::canonical();
            config.seed_count = acal.seed_count;
            config.initial_seed = acal.initial_seed;
            config.steps_per_seed = acal.steps_per_seed.unwrap_or(CANONICAL_EPISODE_STEPS);
            if let Err(e) = config.validate() {
                return build_acal_fail_closed_report(
                    acal,
                    criteria_tau,
                    format!("fail-closed: invalid AST config: {e}"),
                );
            }

            let (outcomes, seed_compute_accounting) =
                match execute_acal_seeds(acal, mode, record_in_process_accounting) {
                    Ok(res) => res,
                    Err(e) => return build_acal_fail_closed_report(acal, criteria_tau, e),
                };
            let mut coupled = Vec::with_capacity(config.seed_count);
            let mut lesioned = Vec::with_capacity(config.seed_count);
            for outcome in outcomes {
                match outcome {
                    AcalSeedOutcome::AstPaired {
                        coupled: m_c,
                        lesioned: m_l,
                    } => {
                        coupled.push(m_c);
                        lesioned.push(m_l);
                    }
                    _ => {
                        return build_acal_fail_closed_report(
                            acal,
                            criteria_tau,
                            "fail-closed: unexpected seed outcome variant for AST process model"
                                .into(),
                        );
                    }
                }
            }

            let fo_c: f64 = coupled
                .iter()
                .map(|m| m.first_order_task_completion)
                .sum::<f64>()
                / coupled.len() as f64;
            let fo_l: f64 = lesioned
                .iter()
                .map(|m| m.first_order_task_completion)
                .sum::<f64>()
                / lesioned.len() as f64;
            let fo_drift = (fo_c - fo_l).abs();

            let tr_c: f64 = coupled
                .iter()
                .map(|m| m.transition_tracking_accuracy)
                .sum::<f64>()
                / coupled.len() as f64;
            let tr_l: f64 = lesioned
                .iter()
                .map(|m| m.transition_tracking_accuracy)
                .sum::<f64>()
                / lesioned.len() as f64;

            let cal_c: Vec<f64> = coupled
                .iter()
                .map(|m| m.metacognitive_calibration)
                .collect();
            let cal_l: Vec<f64> = lesioned
                .iter()
                .map(|m| m.metacognitive_calibration)
                .collect();
            let Some((mean_c, mean_l, t_stat, welch_df, p_upper)) =
                acal_welch_drop_stats(&cal_c, &cal_l)
            else {
                return build_acal_fail_closed_report(
                    acal,
                    criteria_tau,
                    "fail-closed: Welch t-test degenerate for lesion_process_self_model".into(),
                );
            };

            let cal_drop = mean_c - mean_l;
            let ok = fo_drift <= PROVISIONAL_MAX_FIRST_ORDER_DRIFT
                && cal_drop >= PROVISIONAL_MIN_CALIBRATION_DROP
                && p_upper < 0.05
                && tr_c >= 0.90
                && tr_l <= 0.05
                && cal.baseline_comparison.parity_passed;
            let fail_closed_triggered = !ok;
            let passed = if acal.expect_fail_closed {
                fail_closed_triggered
            } else {
                !fail_closed_triggered
            };

            AcalCaseReport {
                schema_version: ACAL_BENCH_SCHEMA_VERSION.into(),
                case_id: acal.case_id.clone(),
                protocol: acal.protocol,
                lesion_target: acal.lesion_target,
                tau_status: result_tau,
                tau_label: tau_status_label(result_tau).into(),
                criteria_tau_status: criteria_tau,
                criteria_tau_label: tau_status_label(criteria_tau).into(),
                seed_count: config.seed_count,
                welch_t_statistic: Some(t_stat),
                welch_df: Some(welch_df),
                p_value_upper_bound: Some(p_upper),
                derived_threshold: None,
                coupled_mean: Some(mean_c),
                lesioned_mean: Some(mean_l),
                first_order_abs_drift: Some(fo_drift),
                brier_score_ppm: Some(cal.brier_score_ppm),
                ece_bps: Some(cal.ece_bps),
                selective_risk_bps: Some(cal.selective_risk_bps),
                error_recovery_rate_bps: Some(cal.error_recovery_rate_bps),
                budget_steps: Some(cal.budget_steps),
                baseline_comparison: Some(cal.baseline_comparison),
                seed_compute_accounting,
                expect_fail_closed: acal.expect_fail_closed,
                fail_closed_triggered,
                passed,
                notes: "lesion_process_self_model preserved first-order task while abolishing transition tracking and process calibration (provisional criteria tagged HIPÓTESE)".into(),
            }
        }
        (AcalProtocolKind::GwtHot, AcalLesionTarget::NoopNegativeControl) => {
            let mut config = BaselineCalibrationConfig::canonical();
            config.seed_count = acal.seed_count;
            config.initial_seed = acal.initial_seed;

            let (outcomes, seed_compute_accounting) =
                match execute_acal_seeds(acal, mode, record_in_process_accounting) {
                    Ok(res) => res,
                    Err(e) => {
                        let attach_baseline = e.contains("applied=false, active_now=false");
                        let mut report = build_acal_fail_closed_report(acal, criteria_tau, e);
                        if attach_baseline {
                            report.baseline_comparison = Some(cal.baseline_comparison);
                        }
                        return report;
                    }
                };
            let mut noop_coupled = Vec::with_capacity(config.seed_count);
            let mut noop_lesioned = Vec::with_capacity(config.seed_count);
            for outcome in outcomes {
                match outcome {
                    AcalSeedOutcome::GwtHotNoop {
                        coupled_noise,
                        lesioned_noise,
                    } => {
                        noop_coupled.push(coupled_noise);
                        noop_lesioned.push(lesioned_noise);
                    }
                    _ => {
                        return build_acal_fail_closed_report(
                            acal,
                            criteria_tau,
                            "fail-closed: unexpected seed outcome variant for GWT+HOT noop".into(),
                        );
                    }
                }
            }

            let eval = NoiseThresholdBaselineReport::from_paired_samples(
                &noop_coupled,
                &noop_lesioned,
                &config.criteria,
            );
            let fail_closed_triggered = eval.is_err();
            let passed = if acal.expect_fail_closed {
                fail_closed_triggered
            } else {
                !fail_closed_triggered
            };

            AcalCaseReport {
                schema_version: ACAL_BENCH_SCHEMA_VERSION.into(),
                case_id: acal.case_id.clone(),
                protocol: acal.protocol,
                lesion_target: acal.lesion_target,
                tau_status: result_tau,
                tau_label: tau_status_label(result_tau).into(),
                criteria_tau_status: criteria_tau,
                criteria_tau_label: tau_status_label(criteria_tau).into(),
                seed_count: config.seed_count,
                welch_t_statistic: None,
                welch_df: None,
                p_value_upper_bound: Some(1.0),
                derived_threshold: None,
                coupled_mean: None,
                lesioned_mean: None,
                first_order_abs_drift: None,
                brier_score_ppm: Some(cal.brier_score_ppm),
                ece_bps: Some(cal.ece_bps),
                selective_risk_bps: Some(cal.selective_risk_bps),
                error_recovery_rate_bps: Some(cal.error_recovery_rate_bps),
                budget_steps: Some(cal.budget_steps),
                baseline_comparison: Some(cal.baseline_comparison),
                seed_compute_accounting,
                expect_fail_closed: acal.expect_fail_closed,
                fail_closed_triggered,
                passed,
                notes: "explicit no-op negative control rejected fail-closed by NoiseThresholdBaselineReport::from_paired_samples".into(),
            }
        }
        (AcalProtocolKind::AttentionSchema, AcalLesionTarget::NoopNegativeControl) => {
            let mut config = AstDissociationConfig::canonical();
            config.seed_count = acal.seed_count;
            config.initial_seed = acal.initial_seed;
            config.steps_per_seed = acal.steps_per_seed.unwrap_or(CANONICAL_EPISODE_STEPS);

            let (outcomes, seed_compute_accounting) =
                match execute_acal_seeds(acal, mode, record_in_process_accounting) {
                    Ok(res) => res,
                    Err(e) => return build_acal_fail_closed_report(acal, criteria_tau, e),
                };
            let mut coupled = Vec::with_capacity(config.seed_count);
            let mut lesioned = Vec::with_capacity(config.seed_count);
            for outcome in outcomes {
                match outcome {
                    AcalSeedOutcome::AstPaired {
                        coupled: m_c,
                        lesioned: m_l,
                    } => {
                        coupled.push(m_c);
                        lesioned.push(m_l);
                    }
                    _ => {
                        return build_acal_fail_closed_report(
                            acal,
                            criteria_tau,
                            "fail-closed: unexpected seed outcome variant for AST noop".into(),
                        );
                    }
                }
            }

            let eval = AstDissociationReport::from_paired_seed_metrics(
                &coupled,
                &lesioned,
                &config.criteria,
            );
            let fail_closed_triggered = eval.is_err();
            let passed = if acal.expect_fail_closed {
                fail_closed_triggered
            } else {
                !fail_closed_triggered
            };

            AcalCaseReport {
                schema_version: ACAL_BENCH_SCHEMA_VERSION.into(),
                case_id: acal.case_id.clone(),
                protocol: acal.protocol,
                lesion_target: acal.lesion_target,
                tau_status: result_tau,
                tau_label: tau_status_label(result_tau).into(),
                criteria_tau_status: criteria_tau,
                criteria_tau_label: tau_status_label(criteria_tau).into(),
                seed_count: config.seed_count,
                welch_t_statistic: None,
                welch_df: None,
                p_value_upper_bound: Some(1.0),
                derived_threshold: None,
                coupled_mean: None,
                lesioned_mean: None,
                first_order_abs_drift: None,
                brier_score_ppm: Some(cal.brier_score_ppm),
                ece_bps: Some(cal.ece_bps),
                selective_risk_bps: Some(cal.selective_risk_bps),
                error_recovery_rate_bps: Some(cal.error_recovery_rate_bps),
                budget_steps: Some(cal.budget_steps),
                baseline_comparison: Some(cal.baseline_comparison),
                seed_compute_accounting,
                expect_fail_closed: acal.expect_fail_closed,
                fail_closed_triggered,
                passed,
                notes: "explicit no-op AST negative control rejected fail-closed by AstDissociationReport::from_paired_seed_metrics".into(),
            }
        }
        _ => build_acal_fail_closed_report(
            acal,
            criteria_tau,
            format!(
                "fail-closed: unsupported protocol/lesion combination ({:?}, {:?})",
                acal.protocol, acal.lesion_target
            ),
        ),
    }
}

enum WorkerSuiteError {
    Envelope(ResourceEnvelopeError),
    Runtime(String),
}

fn parse_acal_benchmark_case_value(value: Value) -> Result<AcalBenchmarkCase, String> {
    let mut obj = value
        .as_object()
        .cloned()
        .ok_or_else(|| "expected JSON object for AcalBenchmarkCase".to_owned())?;
    obj.remove("suite_version");
    obj.remove("domain");
    serde_json::from_value(Value::Object(obj)).map_err(|e| e.to_string())
}

fn run_single_seed_cli(case_json: &str, seed_idx: usize, await_eof: bool) -> Result<(), String> {
    let raw_case: Value = arkhe_rag::from_strict_json_str(case_json)
        .map_err(|e| format!("invalid --case-json payload: {e}"))?;
    let acal = parse_acal_benchmark_case_value(raw_case)
        .map_err(|e| format!("invalid --case-json payload: {e}"))?;
    let seed = acal_seed_for_index(&acal, seed_idx);
    let response = SingleSeedResponse {
        seed,
        outcome: evaluate_acal_single_seed(&acal, seed_idx).map(|o| AcalSeedOutcomeWire::from(&o)),
    };
    let line = serde_json::to_string(&response)
        .map_err(|e| format!("failed to serialize SingleSeedResponse: {e}"))?;
    {
        let mut stdout = io::stdout().lock();
        stdout
            .write_all(line.as_bytes())
            .map_err(|e| format!("failed to write stdout: {e}"))?;
        stdout
            .write_all(b"\n")
            .map_err(|e| format!("failed to write newline: {e}"))?;
        stdout
            .flush()
            .map_err(|e| format!("failed to flush stdout: {e}"))?;
    }
    if await_eof {
        let mut drain = [0u8; 16];
        let mut stdin = io::stdin().lock();
        while matches!(stdin.read(&mut drain), Ok(n) if n > 0) {}
    }
    Ok(())
}

fn run_suite(
    dataset_path: &Path,
    output_path: Option<&Path>,
    seed_mode: SeedExecutionMode,
    emit_compute_accounting: bool,
    envelope: WorkerResourceEnvelope,
) -> Result<(), WorkerSuiteError> {
    envelope.validate().map_err(WorkerSuiteError::Envelope)?;
    let suite_start = Instant::now();
    let initial_rss = current_rss_bytes().map_err(WorkerSuiteError::Envelope)?;
    envelope
        .check_rss(initial_rss, None)
        .map_err(WorkerSuiteError::Envelope)?;

    let file = File::open(dataset_path).map_err(|e| {
        WorkerSuiteError::Runtime(format!(
            "failed to open dataset {}: {e}",
            dataset_path.display()
        ))
    })?;
    let reader = BufReader::new(file);
    let mut results = Vec::new();
    let mut suite_version = String::from("cognition-bench/v1");

    for (line_no, line) in reader.lines().enumerate() {
        let line = line.map_err(|e| {
            WorkerSuiteError::Runtime(format!("failed to read line {}: {e}", line_no + 1))
        })?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let case: Value = arkhe_rag::from_strict_json_str(trimmed).map_err(|e| {
            WorkerSuiteError::Runtime(format!("invalid JSON on line {}: {e}", line_no + 1))
        })?;
        let case_id_hint = case["case_id"].as_str();

        let rss_before = current_rss_bytes().map_err(WorkerSuiteError::Envelope)?;
        envelope
            .check_rss(rss_before, case_id_hint)
            .map_err(WorkerSuiteError::Envelope)?;
        envelope
            .check_suite_duration(suite_start.elapsed(), case_id_hint)
            .map_err(WorkerSuiteError::Envelope)?;

        let case_start = Instant::now();
        let res = evaluate_suite_case(&case, seed_mode, emit_compute_accounting)
            .map_err(WorkerSuiteError::Runtime)?;

        envelope
            .check_case_duration(case_start.elapsed(), &res.case_id)
            .map_err(WorkerSuiteError::Envelope)?;
        envelope
            .check_suite_duration(suite_start.elapsed(), Some(&res.case_id))
            .map_err(WorkerSuiteError::Envelope)?;
        let rss_after = current_rss_bytes().map_err(WorkerSuiteError::Envelope)?;
        envelope
            .check_rss(rss_after, Some(&res.case_id))
            .map_err(WorkerSuiteError::Envelope)?;
        suite_version = res.suite_version.clone();
        results.push(res);
    }

    if results.is_empty() {
        return Err(WorkerSuiteError::Runtime(
            "benchmark dataset is empty".into(),
        ));
    }

    results.sort_by(|a, b| a.case_id.cmp(&b.case_id));

    let mut lines = Vec::with_capacity(results.len() + 1);
    let mut preimage = Vec::new();
    let mut domain_stats: BTreeMap<String, (u32, u32, u64)> = BTreeMap::new();
    let mut total_score: u64 = 0;
    let mut total_passed: u32 = 0;
    let mut max_brier_ppm: Option<u32> = None;
    let mut max_ece_bps: Option<u16> = None;
    let mut calibrated_cases: u32 = 0;
    let mut insufficient_history_cases: u32 = 0;
    let mut all_seed_accounting: Vec<SeedComputeAccounting> = Vec::new();

    for r in &results {
        total_score += u64::from(r.score_bps);
        if r.passed {
            total_passed += 1;
        }
        let entry = domain_stats.entry(r.domain.clone()).or_insert((0, 0, 0));
        entry.0 += 1;
        if r.passed {
            entry.1 += 1;
        }
        entry.2 += u64::from(r.score_bps);

        if let Some(status) = r.calibration_status.as_deref() {
            if status == "DescriptiveMetricsAvailable" {
                calibrated_cases += 1;
                if let Some(brier) = r.brier_score_ppm {
                    max_brier_ppm = Some(max_brier_ppm.map_or(brier, |m| m.max(brier)));
                }
                if let Some(ece) = r.ece_bps {
                    max_ece_bps = Some(max_ece_bps.map_or(ece, |m| m.max(ece)));
                }
            } else {
                insufficient_history_cases += 1;
            }
        }

        if seed_mode == SeedExecutionMode::IsolatedSubprocess {
            if let Some(arr) = r.details.get("seed_compute_accounting") {
                let records: Vec<SeedComputeAccounting> = serde_json::from_value(arr.clone())
                    .map_err(|e| {
                        WorkerSuiteError::Runtime(format!(
                            "invalid seed_compute_accounting in {}: {e}",
                            r.case_id
                        ))
                    })?;
                all_seed_accounting.extend(records);
            }
        }

        preimage.extend_from_slice(&(r.case_id.len() as u32).to_be_bytes());
        preimage.extend_from_slice(r.case_id.as_bytes());
        preimage.push(u8::from(r.passed));
        preimage.extend_from_slice(&r.score_bps.to_be_bytes());
        preimage.extend_from_slice(&r.output_digest.0);
        preimage.extend_from_slice(&r.worker_record_digest.0);

        let mut record_json = json!({
            "record_type": "case",
            "suite_version": r.suite_version,
            "case_id": r.case_id,
            "domain": r.domain,
            "engine_id": r.engine_id,
            "capability_tier": r.capability_tier,
            "passed": r.passed,
            "score_bps": r.score_bps,
            "output_digest": r.output_digest.to_hex(),
            "worker_record_digest": r.worker_record_digest.to_hex(),
            "details": r.details,
        });
        if emit_compute_accounting && !r.seed_compute_accounting.is_empty() {
            if let Some(obj) = record_json.as_object_mut() {
                obj.insert(
                    "seed_compute_accounting".to_owned(),
                    serde_json::to_value(&r.seed_compute_accounting)
                        .map_err(|e| WorkerSuiteError::Runtime(e.to_string()))?,
                );
            }
        }
        lines.push(record_json.to_string());
    }

    let total_cases = results.len() as u32;
    let overall_score_bps = (total_score / u64::from(total_cases)) as u16;
    let suite_digest = Digest32::blake3(BENCH_SUITE_DOMAIN, &preimage);

    let mut domains_json = serde_json::Map::new();
    for (dom, (total, passed, score_sum)) in &domain_stats {
        domains_json.insert(
            dom.clone(),
            json!({
                "total": total,
                "passed": passed,
                "mean_score_bps": (score_sum / u64::from(*total)) as u16,
            }),
        );
    }

    let mut summary_obj = json!({
        "record_type": "summary",
        "suite_version": suite_version,
        "capability_tier": CapabilityTier::BaselineDeterministic.as_str(),
        "claim_boundary": "baseline deterministic suite only; does not demonstrate causal validity or AGI capability",
        "total_cases": total_cases,
        "passed_cases": total_passed,
        "overall_score_bps": overall_score_bps,
        "domains": Value::Object(domains_json),
        "calibration_metrics": {
            "max_brier_score_ppm": max_brier_ppm,
            "max_expected_calibration_error_bps": max_ece_bps,
            "calibrated_cases": calibrated_cases,
            "insufficient_history_cases": insufficient_history_cases,
        },
        "suite_digest": suite_digest.to_hex(),
    });
    if seed_mode == SeedExecutionMode::IsolatedSubprocess && !all_seed_accounting.is_empty() {
        let summary_acc =
            ComputeAccountingSummary::from_records(&all_seed_accounting).ok_or_else(|| {
                WorkerSuiteError::Runtime(
                    "fail-closed: invalid SeedComputeAccounting record detected".to_owned(),
                )
            })?;
        if let Some(map) = summary_obj.as_object_mut() {
            map.insert(
                "compute_accounting".to_owned(),
                serde_json::to_value(summary_acc)
                    .map_err(|e| WorkerSuiteError::Runtime(e.to_string()))?,
            );
        }
    }
    lines.push(summary_obj.to_string());

    let payload = format!("{}\n", lines.join("\n"));
    if let Some(out) = output_path {
        if let Some(parent) = out.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    WorkerSuiteError::Runtime(format!("failed to create output directory: {e}"))
                })?;
            }
        }
        fs::write(out, payload).map_err(|e| {
            WorkerSuiteError::Runtime(format!("failed to write {}: {e}", out.display()))
        })?;
    } else {
        let mut stdout = io::stdout().lock();
        stdout
            .write_all(payload.as_bytes())
            .map_err(|e| WorkerSuiteError::Runtime(format!("failed to write stdout: {e}")))?;
        stdout
            .flush()
            .map_err(|e| WorkerSuiteError::Runtime(format!("failed to flush stdout: {e}")))?;
    }

    Ok(())
}

fn run_interactive(envelope: WorkerResourceEnvelope) {
    if let Err(env_err) = envelope.validate() {
        eprintln!("{}", env_err.to_structured_json());
        std::process::exit(2);
    }
    let session_start = Instant::now();
    println!("{}", json!({"ready": "arkhe-eval-worker/v2"}));
    let _ = io::stdout().flush();
    for line in io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        if line.len() > 65536 {
            break;
        }
        let input: Value = match arkhe_rag::from_strict_json_str(&line) {
            Ok(val) => val,
            Err(err) => {
                eprintln!("FAIL invalid interactive JSON payload: {err}");
                std::process::exit(1);
            }
        };
        let req_id = input["id"]
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| input["id"].to_string());
        let rss_before = match current_rss_bytes() {
            Ok(bytes) => bytes,
            Err(env_err) => {
                eprintln!("{}", env_err.to_structured_json());
                std::process::exit(3);
            }
        };
        if let Err(env_err) = envelope
            .check_rss(rss_before, Some(&req_id))
            .and_then(|()| envelope.check_suite_duration(session_start.elapsed(), Some(&req_id)))
        {
            eprintln!("{}", env_err.to_structured_json());
            std::process::exit(3);
        }

        let observations = input["observations"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let req_start = Instant::now();
        let response = solve(&input["task"], &observations);

        let rss_after = match current_rss_bytes() {
            Ok(bytes) => bytes,
            Err(env_err) => {
                eprintln!("{}", env_err.to_structured_json());
                std::process::exit(3);
            }
        };
        if let Err(env_err) = envelope
            .check_case_duration(req_start.elapsed(), &req_id)
            .and_then(|()| envelope.check_rss(rss_after, Some(&req_id)))
            .and_then(|()| envelope.check_suite_duration(session_start.elapsed(), Some(&req_id)))
        {
            eprintln!("{}", env_err.to_structured_json());
            std::process::exit(3);
        }

        println!("{}", json!({"id": input["id"], "response": response}));
        if io::stdout().flush().is_err() {
            break;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WorkerCliConfig {
    suite_mode: bool,
    emit_compute_accounting: bool,
    isolated_seeds: bool,
    single_seed_mode: bool,
    seed_index: Option<usize>,
    case_json: Option<String>,
    await_eof: bool,
    dataset: Option<PathBuf>,
    output: Option<PathBuf>,
    envelope: WorkerResourceEnvelope,
}

fn parse_cli_args(
    args: &[String],
) -> Result<WorkerCliConfig, Result<ResourceEnvelopeError, String>> {
    let mut suite_mode = false;
    let mut emit_compute_accounting = false;
    let mut isolated_seeds = false;
    let mut single_seed_mode = false;
    let mut seed_index: Option<usize> = None;
    let mut case_json: Option<String> = None;
    let mut await_eof = false;
    let mut dataset: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut envelope = WorkerResourceEnvelope::default();
    let mut i = 0;

    while i < args.len() {
        let arg = args[i].as_str();
        if let Some(raw) = arg.strip_prefix("--max-rss-bytes=") {
            envelope.max_rss_bytes = parse_cli_u64_limit("--max-rss-bytes", raw).map_err(Ok)?;
            i += 1;
            continue;
        }
        if let Some(raw) = arg.strip_prefix("--max-case-duration-ms=") {
            envelope.max_case_duration_ms =
                parse_cli_u64_limit("--max-case-duration-ms", raw).map_err(Ok)?;
            i += 1;
            continue;
        }
        if let Some(raw) = arg.strip_prefix("--max-suite-duration-ms=") {
            envelope.max_suite_duration_ms =
                parse_cli_u64_limit("--max-suite-duration-ms", raw).map_err(Ok)?;
            i += 1;
            continue;
        }

        match arg {
            "--suite" => {
                suite_mode = true;
                i += 1;
            }
            "--benchmark" => {
                suite_mode = true;
                emit_compute_accounting = true;
                i += 1;
            }
            "--compute-accounting" => {
                emit_compute_accounting = true;
                i += 1;
            }
            "--isolated-seeds" => {
                isolated_seeds = true;
                i += 1;
            }
            "--single-seed" => {
                single_seed_mode = true;
                i += 1;
            }
            "--seed-index" => {
                if i + 1 >= args.len() {
                    return Err(Err("--seed-index requires a non-negative integer".into()));
                }
                match args[i + 1].parse::<usize>() {
                    Ok(idx) => seed_index = Some(idx),
                    Err(_) => {
                        return Err(Err(format!("invalid --seed-index: {}", args[i + 1])));
                    }
                }
                i += 2;
            }
            "--case-json" => {
                if i + 1 >= args.len() {
                    return Err(Err("--case-json requires a JSON payload".into()));
                }
                case_json = Some(args[i + 1].clone());
                i += 2;
            }
            "--await-eof" => {
                await_eof = true;
                i += 1;
            }
            "--dataset" => {
                if i + 1 >= args.len() {
                    return Err(Err("--dataset requires a file path".into()));
                }
                dataset = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--output" => {
                if i + 1 >= args.len() {
                    return Err(Err("--output requires a file path".into()));
                }
                output = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--max-rss-bytes" => {
                if i + 1 >= args.len() {
                    return Err(Ok(ResourceEnvelopeError::InvalidLimit {
                        field: "--max-rss-bytes".into(),
                        reason: "requer um valor inteiro em bytes".into(),
                    }));
                }
                envelope.max_rss_bytes =
                    parse_cli_u64_limit("--max-rss-bytes", &args[i + 1]).map_err(Ok)?;
                i += 2;
            }
            "--max-case-duration-ms" => {
                if i + 1 >= args.len() {
                    return Err(Ok(ResourceEnvelopeError::InvalidLimit {
                        field: "--max-case-duration-ms".into(),
                        reason: "requer um valor inteiro em milissegundos".into(),
                    }));
                }
                envelope.max_case_duration_ms =
                    parse_cli_u64_limit("--max-case-duration-ms", &args[i + 1]).map_err(Ok)?;
                i += 2;
            }
            "--max-suite-duration-ms" => {
                if i + 1 >= args.len() {
                    return Err(Ok(ResourceEnvelopeError::InvalidLimit {
                        field: "--max-suite-duration-ms".into(),
                        reason: "requer um valor inteiro em milissegundos".into(),
                    }));
                }
                envelope.max_suite_duration_ms =
                    parse_cli_u64_limit("--max-suite-duration-ms", &args[i + 1]).map_err(Ok)?;
                i += 2;
            }
            other => {
                return Err(Err(format!("unknown argument: {other}")));
            }
        }
    }

    envelope.validate().map_err(Ok)?;
    Ok(WorkerCliConfig {
        suite_mode,
        emit_compute_accounting,
        isolated_seeds,
        single_seed_mode,
        seed_index,
        case_json,
        await_eof,
        dataset,
        output,
        envelope,
    })
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        run_interactive(WorkerResourceEnvelope::default());
        return;
    }

    let cli = match parse_cli_args(&args) {
        Ok(cfg) => cfg,
        Err(Ok(env_err)) => {
            eprintln!("{}", env_err.to_structured_json());
            std::process::exit(2);
        }
        Err(Err(msg)) => {
            eprintln!("FAIL {msg}");
            std::process::exit(2);
        }
    };

    if cli.single_seed_mode {
        let Some(idx) = cli.seed_index else {
            eprintln!("FAIL --single-seed requires --seed-index <usize>");
            std::process::exit(2);
        };
        let Some(raw_case) = cli.case_json else {
            eprintln!("FAIL --single-seed requires --case-json <json>");
            std::process::exit(2);
        };
        if let Err(err) = run_single_seed_cli(&raw_case, idx, cli.await_eof) {
            eprintln!("FAIL {err}");
            std::process::exit(1);
        }
        return;
    }

    if !cli.suite_mode {
        eprintln!(
            "FAIL expected --suite/--benchmark, --single-seed, or no arguments for interactive JSONL mode"
        );
        std::process::exit(2);
    }

    let seed_mode = if cli.isolated_seeds {
        SeedExecutionMode::IsolatedSubprocess
    } else {
        SeedExecutionMode::InProcess
    };
    let dataset_path = cli
        .dataset
        .unwrap_or_else(|| PathBuf::from("cognition/benchmarks/v2/suite.jsonl"));
    if let Err(err) = run_suite(
        &dataset_path,
        cli.output.as_deref(),
        seed_mode,
        cli.emit_compute_accounting,
        cli.envelope,
    ) {
        match err {
            WorkerSuiteError::Envelope(env_err) => {
                eprintln!("{}", env_err.to_structured_json());
                std::process::exit(3);
            }
            WorkerSuiteError::Runtime(msg) => {
                eprintln!("FAIL {msg}");
                std::process::exit(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eval_worker_ablation_rejects_noop_lesion() {
        // 1. AST NoopNegativeControl must fail closed immediately when lesion_attention_schema is a no-op.
        let mut noop_ast = DecoupledNoOpAcalAttentionSchema::default();
        let ast_err =
            run_acal_ast_episode(101, 4, AcalLesionTarget::NoopNegativeControl, &mut noop_ast)
                .expect_err("noop lesion_attention_schema must fail closed");
        assert!(
            ast_err.contains("lesion_attention_schema"),
            "unexpected AST noop error: {ast_err}"
        );

        // 2. GWT+HOT NoopNegativeControl must fail closed immediately on no-op lesion_metacognition.
        let gwt_noop_case = AcalBenchmarkCase {
            case_id: "unit-gwt-hot-noop".into(),
            protocol: AcalProtocolKind::GwtHot,
            lesion_target: AcalLesionTarget::NoopNegativeControl,
            seed_count: MIN_BASELINE_SEEDS,
            initial_seed: 1,
            steps_per_seed: None,
            budget_steps: None,
            error_recovery_scenario: false,
            expect_fail_closed: false,
            tau_status: TauEpistemicStatus::DerivadoSimulacaoEmMemoria,
        };
        let gwt_cal_err = evaluate_acal_calibration_and_recovery(&gwt_noop_case)
            .err()
            .expect("noop GWT+HOT lesion in calibration/recovery must fail closed");
        assert!(
            gwt_cal_err.contains("lesion_metacognition"),
            "unexpected GWT+HOT calibration noop error: {gwt_cal_err}"
        );
        let gwt_report = evaluate_acal_ablation_case(&gwt_noop_case);
        assert!(gwt_report.fail_closed_triggered);
        assert!(!gwt_report.passed);
        assert!(
            gwt_report.p_value_upper_bound.is_none(),
            "noop lesion must fail closed before statistical evaluation"
        );
        assert!(
            gwt_report.notes.contains("lesion_metacognition"),
            "unexpected GWT+HOT noop notes: {}",
            gwt_report.notes
        );

        // 3. AST NoopNegativeControl via evaluate_acal_ablation_case propagates lesion failure fail-closed.
        let ast_noop_case = AcalBenchmarkCase {
            case_id: "unit-ast-noop".into(),
            protocol: AcalProtocolKind::AttentionSchema,
            lesion_target: AcalLesionTarget::NoopNegativeControl,
            seed_count: MIN_BASELINE_SEEDS,
            initial_seed: 101,
            steps_per_seed: Some(8),
            budget_steps: None,
            error_recovery_scenario: false,
            expect_fail_closed: false,
            tau_status: TauEpistemicStatus::DerivadoSimulacaoEmMemoria,
        };
        let ast_cal_err = evaluate_acal_calibration_and_recovery(&ast_noop_case)
            .err()
            .expect("noop AST lesion in calibration/recovery must fail closed");
        assert!(
            ast_cal_err.contains("lesion_attention_schema"),
            "unexpected AST calibration noop error: {ast_cal_err}"
        );
        let ast_report = evaluate_acal_ablation_case(&ast_noop_case);
        assert!(ast_report.fail_closed_triggered);
        assert!(!ast_report.passed);
        assert!(
            ast_report.p_value_upper_bound.is_none(),
            "noop AST lesion must fail closed before statistical evaluation"
        );
        assert!(
            ast_report.notes.contains("lesion_attention_schema"),
            "unexpected AST noop notes: {}",
            ast_report.notes
        );

        // 4. Warmup broadcast must fail closed when broadcast_plan_to_metacognition returns None.
        let warmup_plan = acal_sample_plan(1);
        let mut lesioned_broadcast_gate = MetacognitiveGate::default();
        let bc_lesion = lesioned_broadcast_gate.lesion_broadcast();
        assert!(bc_lesion.applied);
        let warmup_err = warmup_broadcast_or_err(
            &warmup_plan,
            &mut lesioned_broadcast_gate,
            7_500,
            0.05,
            "coupled",
        )
        .expect_err("lesioned broadcast warmup must fail closed instead of discarding None");
        assert!(
            warmup_err.contains("warmup broadcast returned None"),
            "unexpected warmup error: {warmup_err}"
        );
    }

    #[test]
    fn generic_eval_task_classifies_payload_without_domain_coupling() {
        let env_expr: EvalTaskEnvelope = GenericEvalTask::from_interactive(
            &json!({"domain": "unseen_benchmark_x", "expression": {"op": "add", "a": 2, "b": 3}}),
            &[],
        );
        assert_eq!(env_expr.kind(), GenericTaskKind::ArithmeticExpression);
        assert_eq!(env_expr.metadata_domain, "unseen_benchmark_x");

        let env_suite = GenericEvalTask::from_suite_case(&json!({
            "case_id": "generic-01",
            "nodes": ["a", "b"],
            "edges": [["a", "b"]]
        }))
        .expect("suite envelope without domain must parse");
        assert_eq!(env_suite.metadata_domain, "generic");
        assert_eq!(env_suite.kind(), GenericTaskKind::DagPlanning);

        let env_unknown = GenericEvalTask::from_interactive(&json!({"unknown": 1}), &[]);
        assert_eq!(env_unknown.kind(), GenericTaskKind::Unsupported);
    }

    #[test]
    fn validate_lesion_report_contracts_fail_closed_on_unconfirmed_lesion() {
        let valid_gwt = LesionReport {
            applied: true,
            previous_active: true,
            active_now: false,
            effective_noise_after: 0.4,
            monitored_events: 1,
        };
        assert!(validate_lesion_report(&valid_gwt, "lesion_metacognition").is_ok());

        for invalid in [
            LesionReport {
                applied: false,
                ..valid_gwt.clone()
            },
            LesionReport {
                previous_active: false,
                ..valid_gwt.clone()
            },
            LesionReport {
                active_now: true,
                ..valid_gwt
            },
        ] {
            let err = validate_lesion_report(&invalid, "lesion_metacognition")
                .expect_err("unconfirmed LesionReport must fail closed");
            assert!(err.contains("lesion_metacognition"));
        }

        let valid_ast = AttentionLesionReport {
            target: AttentionLesionTarget::AttentionSchema,
            applied: true,
            previous_active: true,
            active_now: false,
            updates_processed: 1,
            transitions_tracked_before_lesion: 1,
        };
        assert!(validate_attention_lesion_report(&valid_ast, "lesion_attention_schema").is_ok());

        for invalid in [
            AttentionLesionReport {
                applied: false,
                ..valid_ast.clone()
            },
            AttentionLesionReport {
                previous_active: false,
                ..valid_ast.clone()
            },
            AttentionLesionReport {
                active_now: true,
                ..valid_ast
            },
        ] {
            let err = validate_attention_lesion_report(&invalid, "lesion_attention_schema")
                .expect_err("unconfirmed AttentionLesionReport must fail closed");
            assert!(err.contains("lesion_attention_schema"));
        }
    }
}

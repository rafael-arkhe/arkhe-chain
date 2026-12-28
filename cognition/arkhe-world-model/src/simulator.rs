//! Typed `CausalSimulator` trait, deterministic linear structural causal
//! model (SCM) baseline, and deterministic state-transition intervention verifier.
//!
//! Strictly adheres to ADR-001: produces only `WorkerExecutionRecord` forecasts
//! and never claims causal validity outside measured synthetic benchmarks.
use crate::Forecast;
use arkhe_agi_invariant_plane::{
    AgiCausalInterventionInput, AgiInvariantVerifier, InvariantError, VerifyCoreBackend,
};
use arkhe_cognition_sdk::{
    agi_invariants::{verdict_label, CODE_ERR_OVERFLOW},
    agi_params,
    worker::WorkerExecutionRecord,
    AgiInvariantGate, AgiVerdictCode, CausalInterventionMetrics, Digest32, EvidenceReader,
    FormalInvariantProofRef, LeanGateError, LeanInvariantGate, VerifyCoreInvariantGate,
    MODEL_CANDIDATE_PAYLOAD_DOMAIN,
};
use arkhe_metacognition::{
    assess_with_snapshot, self_model::HistoryStatus, CalibrationSnapshotContext,
};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

/// Número mínimo de amostras resolvidas exigido para derivar calibração empírica.
pub const DEFAULT_MINIMUM_SAMPLES: u32 = 20;

/// Identificador canônico AACA do algoritmo causal de d-separação e critério backdoor (`A17`).
pub const AACA_CAUSAL_ALGORITHM_ID: &str = "A17";

/// Metadados fechados de `AlgorithmCard` exigidos pela invariante `AACA-I8`
/// (No Free Lunch explícito: `problem_class` e `inductive_bias` obrigatórios).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CausalAlgorithmCardMetadata {
    pub algorithm_id: String,
    pub problem_class: String,
    pub inductive_bias: String,
}

impl CausalAlgorithmCardMetadata {
    /// Constrói os metadados canônicos `A17` para o simulador SCM linear com
    /// verificação determinística de d-separação e critério backdoor.
    #[must_use]
    pub fn a17_linear_scm() -> Self {
        Self {
            algorithm_id: AACA_CAUSAL_ALGORITHM_ID.to_string(),
            problem_class: "linear-scm-dag-backdoor-intervention".to_string(),
            inductive_bias:
                "acyclic-additive-linear-scm-with-d-separation-and-backdoor-identifiability"
                    .to_string(),
        }
    }

    /// Valida em modo fail-closed que `algorithm_id == "A17"`, `problem_class` e
    /// `inductive_bias` estão preenchidos sem placeholders.
    pub fn validate(&self) -> Result<(), SimulationError> {
        if self.algorithm_id.trim() != AACA_CAUSAL_ALGORITHM_ID {
            return Err(SimulationError::MissingAlgorithmCardMetadata(
                "algorithm_id".into(),
            ));
        }
        if self.problem_class.trim().is_empty() {
            return Err(SimulationError::MissingAlgorithmCardMetadata(
                "problem_class".into(),
            ));
        }
        if self.inductive_bias.trim().is_empty() {
            return Err(SimulationError::MissingAlgorithmCardMetadata(
                "inductive_bias".into(),
            ));
        }
        Ok(())
    }
}

/// Nível epistêmico derivado exclusivamente de artefatos verificados (`AACA-I9`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EpistemicTier {
    /// Sem calibração empírica suficiente e sem prova formal verificada.
    Unverified,
    /// Prova formal verificada (`FormalInvariantProofRef`), mas histórico empírico insuficiente.
    FormallyCheckedUncalibrated,
    /// Calibração empírica válida (`HistoryStatus::DescriptiveMetricsAvailable`), sem prova formal.
    EmpiricallyCalibrated,
    /// Calibração empírica válida e prova formal verificada contra os pins compilados.
    CalibratedAndFormallyVerified,
}

/// Estado epistêmico fechado e derivado estritamente a partir de calibração empírica
/// e verificação formal (`AACA-I9`), impedindo promoção manual.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DerivedEpistemicState {
    tier: EpistemicTier,
    calibration_status: HistoryStatus,
    formal_proof_params_digest: Option<Digest32>,
}

impl DerivedEpistemicState {
    /// Deriva o estado epistêmico estritamente a partir de `calibration_status`,
    /// `confidence_bps` e da prova formal opcional [`FormalInvariantProofRef`].
    #[must_use]
    pub fn derive(
        calibration_status: HistoryStatus,
        confidence_bps: Option<u16>,
        formal_proof: Option<&FormalInvariantProofRef>,
    ) -> Self {
        let calibrated = calibration_status == HistoryStatus::DescriptiveMetricsAvailable
            && confidence_bps.is_some();
        let formal_proof_params_digest = formal_proof
            .filter(|proof| proof.validate_against_compiled_pins().is_ok())
            .map(|proof| proof.params_digest);
        let tier = match (calibrated, formal_proof_params_digest.is_some()) {
            (true, true) => EpistemicTier::CalibratedAndFormallyVerified,
            (false, true) => EpistemicTier::FormallyCheckedUncalibrated,
            (true, false) => EpistemicTier::EmpiricallyCalibrated,
            (false, false) => EpistemicTier::Unverified,
        };
        Self {
            tier,
            calibration_status,
            formal_proof_params_digest,
        }
    }

    #[must_use]
    pub const fn tier(&self) -> EpistemicTier {
        self.tier
    }

    #[must_use]
    pub const fn calibration_status(&self) -> HistoryStatus {
        self.calibration_status
    }

    #[must_use]
    pub const fn formal_proof_params_digest(&self) -> Option<Digest32> {
        self.formal_proof_params_digest
    }

    #[must_use]
    pub const fn is_calibrated(&self) -> bool {
        matches!(
            self.tier,
            EpistemicTier::EmpiricallyCalibrated | EpistemicTier::CalibratedAndFormallyVerified
        )
    }

    #[must_use]
    pub const fn has_valid_formal_proof(&self) -> bool {
        self.formal_proof_params_digest.is_some()
    }
}

/// Resultado determinístico da verificação do critério backdoor (`A17` / `A-G4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackdoorCheckResult {
    pub treatment: String,
    pub outcome: String,
    pub adjustment_set: BTreeSet<String>,
    pub d_separated_in_mutilated_graph: bool,
    pub algorithm_card: CausalAlgorithmCardMetadata,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum BayesBallDirection {
    /// Chegou ao nó vindo de um filho (subindo contra a orientação das arestas).
    Up,
    /// Chegou ao nó vindo de um pai (descendo na orientação das arestas).
    Down,
}

struct ValidatedDag {
    nodes: BTreeSet<String>,
    parents: BTreeMap<String, BTreeSet<String>>,
    children: BTreeMap<String, BTreeSet<String>>,
}

fn validate_dag(graph: &CausalGraph) -> Result<ValidatedDag, SimulationError> {
    if graph.nodes.is_empty() {
        return Err(SimulationError::EmptyGraph);
    }

    let mut nodes = BTreeSet::new();
    for node in &graph.nodes {
        if !nodes.insert(node.clone()) {
            return Err(SimulationError::DuplicateNode(node.clone()));
        }
    }

    let mut indegree: BTreeMap<String, usize> = nodes.iter().map(|n| (n.clone(), 0usize)).collect();
    let mut parents: BTreeMap<String, BTreeSet<String>> =
        nodes.iter().map(|n| (n.clone(), BTreeSet::new())).collect();
    let mut children: BTreeMap<String, BTreeSet<String>> =
        nodes.iter().map(|n| (n.clone(), BTreeSet::new())).collect();

    for edge in &graph.edges {
        if !nodes.contains(&edge.from) {
            return Err(SimulationError::UnknownVariable(edge.from.clone()));
        }
        if !nodes.contains(&edge.to) {
            return Err(SimulationError::UnknownVariable(edge.to.clone()));
        }
        if edge.from == edge.to {
            return Err(SimulationError::CycleDetected);
        }
        if children
            .get_mut(&edge.from)
            .expect("validated node")
            .insert(edge.to.clone())
        {
            parents
                .get_mut(&edge.to)
                .expect("validated node")
                .insert(edge.from.clone());
            *indegree.get_mut(&edge.to).expect("validated node") += 1;
        }
    }

    let mut ready: BTreeSet<String> = indegree
        .iter()
        .filter(|(_, &deg)| deg == 0)
        .map(|(node, _)| node.clone())
        .collect();
    let mut visited_count = 0usize;

    while let Some(node) = ready.pop_first() {
        visited_count += 1;
        if let Some(node_children) = children.get(&node) {
            for child in node_children {
                let deg = indegree.get_mut(child).expect("validated child");
                *deg -= 1;
                if *deg == 0 {
                    ready.insert(child.clone());
                }
            }
        }
    }

    if visited_count != nodes.len() {
        return Err(SimulationError::CycleDetected);
    }

    Ok(ValidatedDag {
        nodes,
        parents,
        children,
    })
}

fn ancestors_inclusive(dag: &ValidatedDag, seeds: &BTreeSet<String>) -> BTreeSet<String> {
    let mut ancestors = BTreeSet::new();
    let mut queue = seeds.clone();
    while let Some(node) = queue.pop_first() {
        if ancestors.insert(node.clone()) {
            if let Some(node_parents) = dag.parents.get(&node) {
                for parent in node_parents {
                    if !ancestors.contains(parent) {
                        queue.insert(parent.clone());
                    }
                }
            }
        }
    }
    ancestors
}

fn descendants_of(dag: &ValidatedDag, start: &str) -> BTreeSet<String> {
    let mut descendants = BTreeSet::new();
    let mut queue = BTreeSet::new();
    if let Some(direct_children) = dag.children.get(start) {
        for child in direct_children {
            queue.insert(child.clone());
        }
    }
    while let Some(node) = queue.pop_first() {
        if descendants.insert(node.clone()) {
            if let Some(node_children) = dag.children.get(&node) {
                for child in node_children {
                    if !descendants.contains(child) {
                        queue.insert(child.clone());
                    }
                }
            }
        }
    }
    descendants
}

fn bayes_ball_is_d_separated(
    dag: &ValidatedDag,
    x: &str,
    y: &str,
    conditioning_set: &BTreeSet<String>,
) -> bool {
    if x == y {
        return conditioning_set.contains(x);
    }

    let ancestors_of_z = ancestors_inclusive(dag, conditioning_set);
    let mut visited: BTreeSet<(String, BayesBallDirection)> = BTreeSet::new();
    let mut frontier: BTreeSet<(String, BayesBallDirection)> = BTreeSet::new();
    frontier.insert((x.to_string(), BayesBallDirection::Up));

    let mut reachable = BTreeSet::new();
    while let Some((node, dir)) = frontier.pop_first() {
        if !visited.insert((node.clone(), dir)) {
            continue;
        }
        let observed = conditioning_set.contains(&node);
        match dir {
            BayesBallDirection::Up => {
                if !observed {
                    reachable.insert(node.clone());
                    if let Some(node_parents) = dag.parents.get(&node) {
                        for parent in node_parents {
                            frontier.insert((parent.clone(), BayesBallDirection::Up));
                        }
                    }
                    if let Some(node_children) = dag.children.get(&node) {
                        for child in node_children {
                            frontier.insert((child.clone(), BayesBallDirection::Down));
                        }
                    }
                }
            }
            BayesBallDirection::Down => {
                if !observed {
                    reachable.insert(node.clone());
                    if let Some(node_children) = dag.children.get(&node) {
                        for child in node_children {
                            frontier.insert((child.clone(), BayesBallDirection::Down));
                        }
                    }
                }
                if ancestors_of_z.contains(&node) {
                    if let Some(node_parents) = dag.parents.get(&node) {
                        for parent in node_parents {
                            frontier.insert((parent.clone(), BayesBallDirection::Up));
                        }
                    }
                }
            }
        }
    }

    !reachable.contains(y)
}

/// Verifica deterministicamente se `x` e `y` são d-separados dado `conditioning_set`
/// no DAG causal usando o algoritmo Bayes-Ball (`A17` / `A-G4`).
pub fn is_d_separated(
    graph: &CausalGraph,
    x: &str,
    y: &str,
    conditioning_set: &BTreeSet<String>,
) -> Result<bool, SimulationError> {
    let dag = validate_dag(graph)?;
    if !dag.nodes.contains(x) {
        return Err(SimulationError::UnknownVariable(x.to_string()));
    }
    if !dag.nodes.contains(y) {
        return Err(SimulationError::UnknownVariable(y.to_string()));
    }
    for z in conditioning_set {
        if !dag.nodes.contains(z) {
            return Err(SimulationError::UnknownVariable(z.clone()));
        }
    }
    Ok(bayes_ball_is_d_separated(&dag, x, y, conditioning_set))
}

/// Verifica em modo fail-closed se `adjustment_set` satisfaz o critério backdoor de Pearl
/// para o par `(treatment, outcome)` no DAG causal (`A17` / `A-G4`).
pub fn verify_backdoor_adjustment(
    graph: &CausalGraph,
    treatment: &str,
    outcome: &str,
    adjustment_set: &BTreeSet<String>,
) -> Result<BackdoorCheckResult, SimulationError> {
    let dag = validate_dag(graph)?;
    if !dag.nodes.contains(treatment) {
        return Err(SimulationError::UnknownVariable(treatment.to_string()));
    }
    if !dag.nodes.contains(outcome) {
        return Err(SimulationError::UnknownVariable(outcome.to_string()));
    }
    for z in adjustment_set {
        if !dag.nodes.contains(z) {
            return Err(SimulationError::UnknownVariable(z.clone()));
        }
    }
    if treatment == outcome {
        return Err(SimulationError::ColliderSelectionBias {
            variable: treatment.to_string(),
            reason: "treatment e outcome não podem ser a mesma variável".into(),
        });
    }

    // Condição 1 de Pearl: nenhum nó de `adjustment_set` pode ser descendente de `treatment`
    // (nem o próprio `treatment` ou `outcome`), evitando viés pós-tratamento/colisor.
    let treatment_descendants = descendants_of(&dag, treatment);
    for z in adjustment_set {
        if z == treatment {
            return Err(SimulationError::ColliderSelectionBias {
                variable: z.clone(),
                reason: "condicionamento na própria variável de tratamento".into(),
            });
        }
        if z == outcome {
            return Err(SimulationError::ColliderSelectionBias {
                variable: z.clone(),
                reason: "condicionamento na variável de desfecho (viés pós-tratamento)".into(),
            });
        }
        if treatment_descendants.contains(z) {
            return Err(SimulationError::ColliderSelectionBias {
                variable: z.clone(),
                reason: "condicionamento em descendente de treatment (viés de seleção/colisor)"
                    .into(),
            });
        }
    }

    // Condição 2 de Pearl: `adjustment_set` deve d-separar `treatment` e `outcome` no grafo
    // mutilado G_{\underline{X}} obtido removendo todas as arestas saindo de `treatment`.
    let mutilated = CausalGraph {
        nodes: graph.nodes.clone(),
        edges: graph
            .edges
            .iter()
            .filter(|edge| edge.from != treatment)
            .cloned()
            .collect(),
    };
    let mutilated_dag = validate_dag(&mutilated)?;

    if !bayes_ball_is_d_separated(&mutilated_dag, treatment, outcome, adjustment_set) {
        // Detecta se o condicionamento em algum colisor (ou descendente de colisor, ex. M-bias)
        // em `adjustment_set` foi o responsável por abrir o caminho backdoor.
        for z in adjustment_set {
            let mut without_z = adjustment_set.clone();
            without_z.remove(z);
            if bayes_ball_is_d_separated(&mutilated_dag, treatment, outcome, &without_z) {
                return Err(SimulationError::ColliderSelectionBias {
                    variable: z.clone(),
                    reason:
                        "condicionamento em colisor ou descendente de colisor abriu caminho backdoor (viés M-bias)"
                            .into(),
                });
            }
        }
        return Err(SimulationError::BackdoorPathUnblocked {
            treatment: treatment.to_string(),
            outcome: outcome.to_string(),
        });
    }

    let algorithm_card = CausalAlgorithmCardMetadata::a17_linear_scm();
    algorithm_card.validate()?;

    Ok(BackdoorCheckResult {
        treatment: treatment.to_string(),
        outcome: outcome.to_string(),
        adjustment_set: adjustment_set.clone(),
        d_separated_in_mutilated_graph: true,
        algorithm_card,
    })
}

const SCM_SCENARIO_DOMAIN: &[u8] = b"AKG:WORLD:SCM-SCENARIO:v1\0";
const SCM_FORECAST_DOMAIN: &[u8] = b"AKG:WORLD:SCM-FORECAST:v1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CapabilityTier {
    BaselineDeterministic,
    ShadowCandidate,
    VerifiedDomain,
}

impl CapabilityTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BaselineDeterministic => "baseline-deterministic",
            Self::ShadowCandidate => "shadow-candidate",
            Self::VerifiedDomain => "verified-domain",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CausalEdge {
    pub from: String,
    pub to: String,
    /// Linear causal weight in basis points (10_000 = 1.0x, -5_000 = -0.5x).
    pub weight_bps: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CausalGraph {
    pub nodes: Vec<String>,
    pub edges: Vec<CausalEdge>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intervention {
    pub variable: String,
    pub value_bps: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CausalScenario {
    pub graph: CausalGraph,
    pub initial_values_bps: BTreeMap<String, i64>,
    pub interventions: Vec<Intervention>,
    pub target_variable: String,
    #[serde(default)]
    pub intervention_metrics: Option<CausalInterventionMetrics>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationOutcome {
    pub target_variable: String,
    pub predicted_value_bps: i64,
    pub node_values_bps: BTreeMap<String, i64>,
    pub topological_order: Vec<String>,
    pub uncertainty_bps: Option<u16>,
    pub confidence_bps: Option<u16>,
    pub calibration_status: HistoryStatus,
    pub capability_tier: CapabilityTier,
    pub algorithm_card: CausalAlgorithmCardMetadata,
    pub epistemic_state: DerivedEpistemicState,
    pub scenario_digest: Digest32,
    pub forecast_digest: Digest32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SimulationError {
    EmptyGraph,
    DuplicateNode(String),
    UnknownVariable(String),
    CycleDetected,
    ArithmeticOverflow,
    DuplicateIntervention(String),
    FormalInvariantViolation(InvariantError),
    CausalInvariantRejected(u8),
    LeanGateRejected(AgiVerdictCode),
    LeanGateBridgeError(String),
    BackdoorPathUnblocked { treatment: String, outcome: String },
    ColliderSelectionBias { variable: String, reason: String },
    MissingAlgorithmCardMetadata(String),
    DuplicateMechanismEdge { from: String, to: String },
    DuplicateTaskId(String),
}

impl fmt::Display for SimulationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyGraph => write!(f, "causal graph must contain at least one node"),
            Self::DuplicateNode(node) => write!(f, "duplicate node in causal graph: {node}"),
            Self::UnknownVariable(var) => write!(f, "unknown variable in causal scenario: {var}"),
            Self::CycleDetected => write!(f, "causal graph contains a cycle"),
            Self::ArithmeticOverflow => write!(f, "arithmetic overflow during SCM propagation"),
            Self::DuplicateIntervention(var) => {
                write!(f, "duplicate intervention on variable: {var}")
            }
            Self::FormalInvariantViolation(err) => {
                write!(f, "causal scenario violated formal AGI invariant: {err}")
            }
            Self::CausalInvariantRejected(code) => write!(
                f,
                "causal intervention rejected by AGI invariant gate: {} (code={code})",
                verdict_label(*code)
            ),
            Self::LeanGateRejected(code) => {
                write!(
                    f,
                    "intervenção causal rejeitada pelo núcleo Lean 4 (veredito: {code})"
                )
            }
            Self::LeanGateBridgeError(reason) => {
                write!(f, "falha na ponte Lean 4 AGIKernel (fail-closed): {reason}")
            }
            Self::BackdoorPathUnblocked { treatment, outcome } => {
                write!(
                    f,
                    "caminho backdoor não bloqueado entre '{treatment}' e '{outcome}' (confundidor aberto)"
                )
            }
            Self::ColliderSelectionBias { variable, reason } => {
                write!(
                    f,
                    "viés de seleção/colisor ao condicionar em '{variable}': {reason}"
                )
            }
            Self::MissingAlgorithmCardMetadata(field) => {
                write!(
                    f,
                    "metadado obrigatório de AlgorithmCard ausente ou inválido: {field}"
                )
            }
            Self::DuplicateMechanismEdge { from, to } => {
                write!(
                    f,
                    "aresta causal duplicada no embedding: '{from}' -> '{to}'"
                )
            }
            Self::DuplicateTaskId(task_id) => {
                write!(
                    f,
                    "task_id duplicado na distribuição de tarefas de treino: {task_id}"
                )
            }
        }
    }
}

impl std::error::Error for SimulationError {}

/// Pure-Rust contract for causal world-model engines.
pub trait CausalSimulator {
    fn engine_id(&self) -> &'static str;
    fn capability_tier(&self) -> CapabilityTier;
    fn simulate_causal(
        &self,
        scenario: &CausalScenario,
    ) -> Result<(SimulationOutcome, WorkerExecutionRecord), SimulationError>;
}

/// Minimal deterministic linear Structural Causal Model (SCM) baseline.
///
/// Supports `do(X = v)` interventions by severing incoming edges to intervened
/// variables and propagating additive linear effects (`weight_bps / 10_000`) in
/// deterministic lexicographical topological order. When backed by an injected
/// [`LeanInvariantGate`], enforces `check_causal_intervention` in fail-closed mode.
#[derive(Clone)]
pub struct LinearScmBaselineSimulator {
    lean_gate: Option<Arc<dyn LeanInvariantGate>>,
    algorithm_card: CausalAlgorithmCardMetadata,
}

impl Default for LinearScmBaselineSimulator {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for LinearScmBaselineSimulator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinearScmBaselineSimulator")
            .field("lean_gate_attached", &self.lean_gate.is_some())
            .field("algorithm_card", &self.algorithm_card)
            .finish()
    }
}

impl LinearScmBaselineSimulator {
    /// Cria o simulador linear SCM padrão sem porta FFI acoplada.
    #[must_use]
    pub fn new() -> Self {
        Self {
            lean_gate: None,
            algorithm_card: CausalAlgorithmCardMetadata::a17_linear_scm(),
        }
    }

    /// Cria o simulador linear SCM acoplado a uma porta [`LeanInvariantGate`] para
    /// validação em tempo de execução via `check_causal_intervention`.
    #[must_use]
    pub fn with_lean_gate(gate: Arc<dyn LeanInvariantGate>) -> Self {
        Self {
            lean_gate: Some(gate),
            algorithm_card: CausalAlgorithmCardMetadata::a17_linear_scm(),
        }
    }

    /// Cria o simulador linear SCM validando metadados explícitos de `AlgorithmCard` (`AACA-I8`).
    pub fn with_algorithm_card(
        algorithm_card: CausalAlgorithmCardMetadata,
    ) -> Result<Self, SimulationError> {
        algorithm_card.validate()?;
        Ok(Self {
            lean_gate: None,
            algorithm_card,
        })
    }

    /// Retorna os metadados fechados de `AlgorithmCard` (`AACA-I8`) deste simulador.
    #[must_use]
    pub fn algorithm_card(&self) -> &CausalAlgorithmCardMetadata {
        &self.algorithm_card
    }

    /// Executa a simulação causal linear SCM aplicando calibração empírica opcional
    /// a partir de um instantâneo de coorte de `arkhe-metacognition`.
    ///
    /// Quando não há instantâneo válido ou a contagem de amostras é inferior a
    /// [`DEFAULT_MINIMUM_SAMPLES`], retorna `confidence_bps = None` e
    /// `calibration_status = HistoryStatus::InsufficientHistory`, sem jamais
    /// preencher `uncertainty_bps` com um valor fixo (`5000`).
    pub fn simulate_causal_calibrated(
        &self,
        scenario: &CausalScenario,
        calibration: Option<CalibrationSnapshotContext<'_>>,
    ) -> Result<(SimulationOutcome, WorkerExecutionRecord), SimulationError> {
        self.run_scm(scenario, calibration, &VerifyCoreBackend::new())
    }
}

fn derive_causal_intervention_metrics(values: &BTreeMap<String, i64>) -> CausalInterventionMetrics {
    let scale_bps_to_e6 = |key: &str, default_e6: u64| -> u64 {
        values
            .get(key)
            .map(|&v| u64::try_from(v).unwrap_or(0).saturating_mul(100))
            .unwrap_or(default_e6)
    };
    CausalInterventionMetrics {
        safety_e6: scale_bps_to_e6("safety", 900_000),
        utility_e6: scale_bps_to_e6("utility", 850_000),
        error_bound_e6: scale_bps_to_e6("error_bound", 0),
    }
}

impl LinearScmBaselineSimulator {
    /// Executes causal SCM simulation while enforcing formal `validate_causal_intervention`
    /// invariants through the provided [`AgiInvariantVerifier`] and binding the resulting
    /// [`arkhe_cognition_sdk::FormalInvariantProofRef`] to the emitted [`WorkerExecutionRecord`].
    pub fn simulate_causal_with_verifier(
        &self,
        scenario: &CausalScenario,
        verifier: &dyn AgiInvariantVerifier,
    ) -> Result<(SimulationOutcome, WorkerExecutionRecord), SimulationError> {
        self.run_simulation(scenario, verifier)
    }

    fn run_simulation(
        &self,
        scenario: &CausalScenario,
        verifier: &dyn AgiInvariantVerifier,
    ) -> Result<(SimulationOutcome, WorkerExecutionRecord), SimulationError> {
        self.run_scm(scenario, None, verifier)
    }
}

impl LinearScmBaselineSimulator {
    fn run_scm(
        &self,
        scenario: &CausalScenario,
        calibration: Option<CalibrationSnapshotContext<'_>>,
        verifier: &dyn AgiInvariantVerifier,
    ) -> Result<(SimulationOutcome, WorkerExecutionRecord), SimulationError> {
        self.algorithm_card.validate()?;

        if scenario.graph.nodes.is_empty() {
            return Err(SimulationError::EmptyGraph);
        }

        let mut node_set = BTreeSet::new();
        for node in &scenario.graph.nodes {
            if !node_set.insert(node.clone()) {
                return Err(SimulationError::DuplicateNode(node.clone()));
            }
        }

        if !node_set.contains(&scenario.target_variable) {
            return Err(SimulationError::UnknownVariable(
                scenario.target_variable.clone(),
            ));
        }

        for var in scenario.initial_values_bps.keys() {
            if !node_set.contains(var) {
                return Err(SimulationError::UnknownVariable(var.clone()));
            }
        }

        let mut interventions = BTreeMap::new();
        for iv in &scenario.interventions {
            if !node_set.contains(&iv.variable) {
                return Err(SimulationError::UnknownVariable(iv.variable.clone()));
            }
            if interventions
                .insert(iv.variable.clone(), iv.value_bps)
                .is_some()
            {
                return Err(SimulationError::DuplicateIntervention(iv.variable.clone()));
            }
        }

        let mut indegree: BTreeMap<String, usize> =
            node_set.iter().map(|n| (n.clone(), 0usize)).collect();
        let mut outgoing: BTreeMap<String, Vec<(String, i32)>> =
            node_set.iter().map(|n| (n.clone(), Vec::new())).collect();
        let mut incoming: BTreeMap<String, Vec<(String, i32)>> =
            node_set.iter().map(|n| (n.clone(), Vec::new())).collect();

        let mut sorted_edges = scenario.graph.edges.clone();
        sorted_edges.sort_by(|a, b| {
            a.from
                .cmp(&b.from)
                .then_with(|| a.to.cmp(&b.to))
                .then_with(|| a.weight_bps.cmp(&b.weight_bps))
        });

        for edge in &sorted_edges {
            if !node_set.contains(&edge.from) {
                return Err(SimulationError::UnknownVariable(edge.from.clone()));
            }
            if !node_set.contains(&edge.to) {
                return Err(SimulationError::UnknownVariable(edge.to.clone()));
            }
            if edge.from == edge.to {
                return Err(SimulationError::CycleDetected);
            }
            *indegree.get_mut(&edge.to).expect("validated node") += 1;
            outgoing
                .get_mut(&edge.from)
                .expect("validated node")
                .push((edge.to.clone(), edge.weight_bps));
            incoming
                .get_mut(&edge.to)
                .expect("validated node")
                .push((edge.from.clone(), edge.weight_bps));
        }

        // Deterministic Kahn topological sort with lexicographical tie-breaking.
        let mut ready: BTreeSet<String> = indegree
            .iter()
            .filter(|(_, &deg)| deg == 0)
            .map(|(node, _)| node.clone())
            .collect();
        let mut topological_order = Vec::with_capacity(node_set.len());

        while let Some(node) = ready.pop_first() {
            topological_order.push(node.clone());
            if let Some(children) = outgoing.get(&node) {
                for (child, _) in children {
                    let deg = indegree.get_mut(child).expect("validated child");
                    *deg -= 1;
                    if *deg == 0 {
                        ready.insert(child.clone());
                    }
                }
            }
        }

        if topological_order.len() != node_set.len() {
            return Err(SimulationError::CycleDetected);
        }

        // Propagate structural equations in topological order.
        // An intervention do(X = v) severs incoming edges and fixes X = v.
        let mut values: BTreeMap<String, i64> = BTreeMap::new();
        for node in &topological_order {
            if let Some(&forced) = interventions.get(node) {
                values.insert(node.clone(), forced);
                continue;
            }
            let base = i128::from(*scenario.initial_values_bps.get(node).unwrap_or(&0));
            let mut sum = base;
            for (parent, weight_bps) in incoming.get(node).expect("validated node") {
                let parent_val = i128::from(*values.get(parent).expect("parent computed"));
                let weighted = parent_val
                    .checked_mul(i128::from(*weight_bps))
                    .ok_or(SimulationError::ArithmeticOverflow)?;
                // Truncating integer division scaled by 10_000 bps.
                let delta = weighted / 10_000;
                sum = sum
                    .checked_add(delta)
                    .ok_or(SimulationError::ArithmeticOverflow)?;
            }
            let final_val = i64::try_from(sum).map_err(|_| SimulationError::ArithmeticOverflow)?;
            values.insert(node.clone(), final_val);
        }

        let predicted_value_bps = *values
            .get(&scenario.target_variable)
            .expect("target validated");

        // Enforce Lean 4 causal intervention and trajectory invariants via VerifyCoreInvariantGate.
        let gate = VerifyCoreInvariantGate;
        let safety_e6 = extract_metric_e6(
            &values,
            "safety_e6",
            "safety",
            agi_params::FIXED_POINT_SCALE,
        )?;
        let utility_e6 = extract_metric_e6(
            &values,
            "utility_e6",
            "utility",
            agi_params::FIXED_POINT_SCALE,
        )?;
        let error_bound_e6 = extract_metric_e6(&values, "error_bound_e6", "error_bound", 0)?;

        let causal_verdict =
            gate.validate_causal_intervention(safety_e6, utility_e6, error_bound_e6);
        if !causal_verdict.is_ok() {
            return Err(SimulationError::CausalInvariantRejected(
                causal_verdict.code,
            ));
        }

        let has_trajectory_params = values.contains_key("lipschitz_e6")
            || values.contains_key("lipschitz")
            || values.contains_key("intervention_delta_e6")
            || values.contains_key("intervention_delta");
        if scenario.interventions.len() > 1 || has_trajectory_params {
            let cap_e6 = extract_metric_e6(
                &values,
                "capability_e6",
                "capability",
                agi_params::CAPABILITY_CEILING_U64,
            )?;
            let lipschitz_e6 = extract_metric_e6(
                &values,
                "lipschitz_e6",
                "lipschitz",
                agi_params::FIXED_POINT_SCALE,
            )?;
            let step_delta_e6 = extract_metric_e6(
                &values,
                "intervention_delta_e6",
                "intervention_delta",
                error_bound_e6,
            )?;
            let step_count = scenario.interventions.len().max(1);
            let mut cumulative_error_e6: u64 = 0;
            for _ in 0..step_count {
                let traj_verdict = gate.validate_causal_trajectory_step(
                    safety_e6,
                    utility_e6,
                    cap_e6,
                    lipschitz_e6,
                    step_delta_e6,
                    cumulative_error_e6,
                );
                if !traj_verdict.is_ok() {
                    return Err(SimulationError::CausalInvariantRejected(traj_verdict.code));
                }
                cumulative_error_e6 = cumulative_error_e6
                    .checked_add(step_delta_e6)
                    .ok_or(SimulationError::CausalInvariantRejected(CODE_ERR_OVERFLOW))?;
            }
        }

        // Emit FormalInvariantProofRef via the unified dual-backend invariant plane.
        let invariant_proof = verifier
            .check_causal_intervention(&AgiCausalInterventionInput {
                safety_e6,
                utility_e6,
                error_bound_e6,
            })
            .map_err(SimulationError::FormalInvariantViolation)?;

        let scenario_digest = hash_scenario(
            &node_set,
            &sorted_edges,
            &scenario.initial_values_bps,
            &interventions,
            &scenario.target_variable,
        );
        let forecast_digest = hash_forecast(
            self.engine_id(),
            scenario_digest,
            &scenario.target_variable,
            predicted_value_bps,
            &values,
        );

        if let Some(gate) = &self.lean_gate {
            let metrics = scenario
                .intervention_metrics
                .unwrap_or_else(|| derive_causal_intervention_metrics(&values));
            gate.check_causal_intervention(&metrics)
                .map_err(|err| match err {
                    LeanGateError::Rejected(code) => SimulationError::LeanGateRejected(code),
                    LeanGateError::Bridge(msg) => SimulationError::LeanGateBridgeError(msg),
                })?;
        } else if scenario.intervention_metrics.is_some() {
            return Err(SimulationError::LeanGateBridgeError(
                "porta Lean FFI ausente para validação de intervenção causal".into(),
            ));
        }

        let metric_uncertainty_bps = scenario
            .intervention_metrics
            .map(|m| u16::try_from(m.error_bound_e6 / 100).unwrap_or(10_000));

        let (confidence_bps, uncertainty_bps, calibration_status, evidence_refs, uncertainty_note) =
            match calibration {
                Some(ctx) => {
                    let (assessment, assess_record) =
                        assess_with_snapshot(scenario_digest, forecast_digest, vec![], Some(ctx));
                    let calibrated = assessment.calibration_status
                        == HistoryStatus::DescriptiveMetricsAvailable
                        && assessment.sample_count >= DEFAULT_MINIMUM_SAMPLES
                        && assessment.confidence_bps.is_some();
                    if calibrated {
                        let conf = assessment.confidence_bps;
                        let unc = metric_uncertainty_bps
                            .or_else(|| conf.map(|c| 10_000u16.saturating_sub(c)));
                        (
                            conf,
                            unc,
                            HistoryStatus::DescriptiveMetricsAvailable,
                            assess_record.evidence_refs,
                            Some(assessment.uncertainty),
                        )
                    } else {
                        (
                            None,
                            metric_uncertainty_bps,
                            HistoryStatus::InsufficientHistory,
                            assess_record.evidence_refs,
                            Some(format!("InsufficientHistory: {}", assessment.uncertainty)),
                        )
                    }
                }
                None => (
                    None,
                    metric_uncertainty_bps,
                    HistoryStatus::InsufficientHistory,
                    vec![],
                    Some(format!(
                        "InsufficientHistory: uncalibrated linear SCM baseline (minimum {DEFAULT_MINIMUM_SAMPLES} samples required); causal validity outside synthetic DAG benchmark not demonstrated"
                    )),
                ),
            };

        let epistemic_state = DerivedEpistemicState::derive(
            calibration_status,
            confidence_bps,
            Some(&invariant_proof),
        );

        let outcome = SimulationOutcome {
            target_variable: scenario.target_variable.clone(),
            predicted_value_bps,
            node_values_bps: values,
            topological_order,
            uncertainty_bps,
            confidence_bps,
            calibration_status,
            capability_tier: self.capability_tier(),
            algorithm_card: self.algorithm_card.clone(),
            epistemic_state,
            scenario_digest,
            forecast_digest,
        };

        let record = WorkerExecutionRecord {
            classification: None,
            operation: None,
            module_id: "arkhe-world-model".into(),
            module_version: env!("CARGO_PKG_VERSION").into(),
            input_digest: scenario_digest,
            output_digest: forecast_digest,
            evidence_refs,
            confidence_bps,
            uncertainty_note,
            execution_id: format!("world-scm:{}", forecast_digest.to_hex()),
            formal_invariant_proof: Some(invariant_proof),
        };

        Ok((outcome, record))
    }
}

impl CausalSimulator for LinearScmBaselineSimulator {
    fn engine_id(&self) -> &'static str {
        "arkhe-world-model/linear-scm-baseline/v1"
    }

    fn capability_tier(&self) -> CapabilityTier {
        CapabilityTier::BaselineDeterministic
    }

    fn simulate_causal(
        &self,
        scenario: &CausalScenario,
    ) -> Result<(SimulationOutcome, WorkerExecutionRecord), SimulationError> {
        self.simulate_causal_with_verifier(scenario, &VerifyCoreBackend::new())
    }
}

fn extract_metric_e6(
    values: &BTreeMap<String, i64>,
    e6_key: &str,
    bps_key: &str,
    default_e6: u64,
) -> Result<u64, SimulationError> {
    if let Some(&v) = values.get(e6_key) {
        return u64::try_from(v)
            .map_err(|_| SimulationError::CausalInvariantRejected(CODE_ERR_OVERFLOW));
    }
    if let Some(&v) = values.get(bps_key) {
        let non_neg = u64::try_from(v)
            .map_err(|_| SimulationError::CausalInvariantRejected(CODE_ERR_OVERFLOW))?;
        return non_neg
            .checked_mul(100)
            .ok_or(SimulationError::CausalInvariantRejected(CODE_ERR_OVERFLOW));
    }
    Ok(default_e6)
}

fn push_str(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn hash_scenario(
    nodes: &BTreeSet<String>,
    edges: &[CausalEdge],
    initial: &BTreeMap<String, i64>,
    interventions: &BTreeMap<String, i64>,
    target: &str,
) -> Digest32 {
    let mut buf = Vec::new();
    buf.extend_from_slice(&(nodes.len() as u32).to_be_bytes());
    for n in nodes {
        push_str(&mut buf, n);
    }
    buf.extend_from_slice(&(edges.len() as u32).to_be_bytes());
    for e in edges {
        push_str(&mut buf, &e.from);
        push_str(&mut buf, &e.to);
        buf.extend_from_slice(&e.weight_bps.to_be_bytes());
    }
    buf.extend_from_slice(&(initial.len() as u32).to_be_bytes());
    for (k, v) in initial {
        push_str(&mut buf, k);
        buf.extend_from_slice(&v.to_be_bytes());
    }
    buf.extend_from_slice(&(interventions.len() as u32).to_be_bytes());
    for (k, v) in interventions {
        push_str(&mut buf, k);
        buf.extend_from_slice(&v.to_be_bytes());
    }
    push_str(&mut buf, target);
    Digest32::blake3(SCM_SCENARIO_DOMAIN, &buf)
}

fn hash_forecast(
    engine_id: &str,
    scenario_digest: Digest32,
    target: &str,
    predicted_value_bps: i64,
    values: &BTreeMap<String, i64>,
) -> Digest32 {
    let mut buf = Vec::new();
    push_str(&mut buf, engine_id);
    buf.extend_from_slice(&scenario_digest.0);
    push_str(&mut buf, target);
    buf.extend_from_slice(&predicted_value_bps.to_be_bytes());
    buf.extend_from_slice(&(values.len() as u32).to_be_bytes());
    for (k, v) in values {
        push_str(&mut buf, k);
        buf.extend_from_slice(&v.to_be_bytes());
    }
    Digest32::blake3(SCM_FORECAST_DOMAIN, &buf)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", deny_unknown_fields)]
pub enum StateValue {
    Int(i64),
    Bool(bool),
    Text(String),
}

pub type WorldState = BTreeMap<String, StateValue>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum StateCondition {
    Equals { key: String, expected: StateValue },
    AtLeast { key: String, min: i64 },
    AtMost { key: String, max: i64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum StateEffect {
    Set { key: String, value: StateValue },
    AddInt { key: String, delta: i64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum CausalInvariant {
    MinInt {
        key: String,
        min: i64,
    },
    MaxInt {
        key: String,
        max: i64,
    },
    Equals {
        key: String,
        expected: StateValue,
    },
    RequiresWhen {
        condition_key: String,
        condition_value: StateValue,
        required_key: String,
        required_value: StateValue,
    },
    Immutable {
        key: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateIntervention {
    pub intervention_id: String,
    pub preconditions: Vec<StateCondition>,
    pub effects: Vec<StateEffect>,
    pub claimed_outcome: WorldState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimulationScenario {
    pub scenario_id: String,
    pub candidate_evidence_ref: Digest32,
    pub initial_state: WorldState,
    pub invariants: Vec<CausalInvariant>,
    pub interventions: Vec<StateIntervention>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationVerdict {
    pub valid: bool,
    pub final_state: WorldState,
    pub steps_verified: usize,
    pub prediction_matches: usize,
    pub prediction_checks: usize,
    pub causal_score_bps: u16,
    pub uncertainty_bps: u16,
    pub failure_reason: Option<String>,
}

fn check_condition(state: &WorldState, cond: &StateCondition) -> bool {
    match cond {
        StateCondition::Equals { key, expected } => state.get(key) == Some(expected),
        StateCondition::AtLeast { key, min } => {
            matches!(state.get(key), Some(StateValue::Int(v)) if v >= min)
        }
        StateCondition::AtMost { key, max } => {
            matches!(state.get(key), Some(StateValue::Int(v)) if v <= max)
        }
    }
}

fn check_invariant(
    initial: &WorldState,
    current: &WorldState,
    invariant: &CausalInvariant,
) -> Result<(), &'static str> {
    match invariant {
        CausalInvariant::MinInt { key, min } => match current.get(key) {
            Some(StateValue::Int(v)) if v >= min => Ok(()),
            _ => Err("causal invariant violated: MinInt"),
        },
        CausalInvariant::MaxInt { key, max } => match current.get(key) {
            Some(StateValue::Int(v)) if v <= max => Ok(()),
            _ => Err("causal invariant violated: MaxInt"),
        },
        CausalInvariant::Equals { key, expected } => {
            if current.get(key) == Some(expected) {
                Ok(())
            } else {
                Err("causal invariant violated: Equals")
            }
        }
        CausalInvariant::RequiresWhen {
            condition_key,
            condition_value,
            required_key,
            required_value,
        } => {
            if current.get(condition_key) == Some(condition_value)
                && current.get(required_key) != Some(required_value)
            {
                Err("causal invariant violated: RequiresWhen")
            } else {
                Ok(())
            }
        }
        CausalInvariant::Immutable { key } => {
            if current.get(key) == initial.get(key) {
                Ok(())
            } else {
                Err("causal invariant violated: Immutable")
            }
        }
    }
}

/// Simula e verifica deterministicamente intervencoes propostas contra invariantes de dominio.
/// Rejeita (fail-closed) candidatos nao ancorados em `EvidenceReader`, pre-condicoes
/// insatisfeitas, overflow aritmetico ou violacoes de invariantes causais.
pub fn verify_interventions(
    scenario: &SimulationScenario,
    raw_candidate_payload: &[u8],
    evidence: &EvidenceReader,
) -> Result<(SimulationVerdict, Forecast, WorkerExecutionRecord), &'static str> {
    if scenario.scenario_id.trim().is_empty() || scenario.interventions.is_empty() {
        return Err("invalid or empty simulation scenario");
    }
    evidence.verify_payload(
        scenario.candidate_evidence_ref,
        MODEL_CANDIDATE_PAYLOAD_DOMAIN,
        raw_candidate_payload,
    )?;

    for invariant in &scenario.invariants {
        check_invariant(&scenario.initial_state, &scenario.initial_state, invariant)?;
    }

    let mut state = scenario.initial_state.clone();
    let mut steps_verified = 0usize;
    let mut prediction_checks = 0usize;
    let mut prediction_matches = 0usize;

    for intervention in &scenario.interventions {
        if intervention.intervention_id.trim().is_empty() {
            return Err("empty intervention id");
        }
        for cond in &intervention.preconditions {
            if !check_condition(&state, cond) {
                return Err("intervention precondition not satisfied");
            }
        }
        for effect in &intervention.effects {
            match effect {
                StateEffect::Set { key, value } => {
                    state.insert(key.clone(), value.clone());
                }
                StateEffect::AddInt { key, delta } => {
                    let current = match state.get(key) {
                        Some(StateValue::Int(v)) => *v,
                        _ => return Err("AddInt requires existing integer state key"),
                    };
                    let next = current
                        .checked_add(*delta)
                        .ok_or("integer overflow during causal simulation")?;
                    state.insert(key.clone(), StateValue::Int(next));
                }
            }
        }
        for invariant in &scenario.invariants {
            check_invariant(&scenario.initial_state, &state, invariant)?;
        }
        for (k, expected_val) in &intervention.claimed_outcome {
            prediction_checks += 1;
            if state.get(k) == Some(expected_val) {
                prediction_matches += 1;
            }
        }
        steps_verified += 1;
    }

    let causal_score_bps = if prediction_checks == 0 {
        8_500u16
    } else {
        ((prediction_matches as u64 * 10_000) / prediction_checks as u64) as u16
    };
    let uncertainty_bps = 10_000u16.saturating_sub(causal_score_bps);

    let verdict = SimulationVerdict {
        valid: true,
        final_state: state,
        steps_verified,
        prediction_matches,
        prediction_checks,
        causal_score_bps,
        uncertainty_bps,
        failure_reason: None,
    };

    let scenario_bytes =
        serde_json::to_vec(scenario).map_err(|_| "scenario serialization failed")?;
    let verdict_bytes = serde_json::to_vec(&verdict).map_err(|_| "verdict serialization failed")?;
    let scenario_digest = Digest32::blake3(b"AKG:WORLD:SCENARIO:v1\0", &scenario_bytes);
    let forecast_digest = Digest32::blake3(b"AKG:WORLD:FORECAST:v1\0", &verdict_bytes);

    let forecast = Forecast {
        scenario_digest,
        forecast_digest,
        uncertainty_bps,
    };
    let record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-world-model".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest: scenario_digest,
        output_digest: forecast_digest,
        evidence_refs: vec![scenario.candidate_evidence_ref],
        confidence_bps: Some(causal_score_bps),
        uncertainty_note: Some(format!(
            "deterministic causal simulation verified {steps_verified} interventions (prediction_agreement={prediction_matches}/{prediction_checks}, uncertainty_bps={uncertainty_bps})"
        )),
        execution_id: format!("world:{}", forecast_digest.to_hex()),
        formal_invariant_proof: None,
    };
    Ok((verdict, forecast, record))
}

/// Domínio criptográfico BLAKE3 para o digest canônico do DAG causal de uma tarefa (`META-G1`).
pub const CAUSAL_TASK_GRAPH_DOMAIN: &[u8] = b"AKG:WORLD:CAUSAL-TASK-GRAPH:v1\0";

/// Domínio criptográfico BLAKE3 para o digest canônico de [`CausalTaskEmbedding`] (`META-G1`).
pub const CAUSAL_TASK_EMBEDDING_DOMAIN: &[u8] = b"AKG:WORLD:CAUSAL-TASK-EMBEDDING:v1\0";

/// Domínio criptográfico BLAKE3 para o digest canônico de [`TrainingTaskDistribution`] (`META-G3`).
pub const TRAINING_TASK_DISTRIBUTION_DOMAIN: &[u8] = b"AKG:WORLD:TRAINING-TASK-DIST:v1\0";

/// Assinatura estrutural de um mecanismo causal orientado para comparação entre tarefas (`META-G1`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CausalMechanismSignature {
    pub from: String,
    pub to: String,
    /// Peso causal quantizado em basis points (`10_000` = `1.0x`).
    pub weight_bps: i32,
}

/// Embedding causal de uma tarefa derivado de seu DAG causal (`META-G1`).
///
/// Representa a estrutura causal da tarefa além de similaridade de features,
/// permitindo detectar divergência estrutural ou inversão de mecanismos em adaptação OOD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CausalTaskEmbedding {
    pub task_id: String,
    /// Conjunto ordenado de variáveis pertencentes ao DAG causal da tarefa.
    pub causal_variables: BTreeSet<String>,
    /// Mecanismos causais orientados ordenados deterministicamente.
    pub mechanisms: Vec<CausalMechanismSignature>,
    /// Assinatura opcional de features observáveis (em bps) para contraste com similaridade causal.
    pub feature_signature_bps: Vec<i32>,
    /// Digest BLAKE3 canônico da estrutura do DAG causal.
    pub causal_graph_digest: Digest32,
    /// Digest BLAKE3 canônico do embedding causal completo.
    pub embedding_digest: Digest32,
}

impl CausalTaskEmbedding {
    fn compute_digests(
        task_id: &str,
        causal_variables: &BTreeSet<String>,
        mechanisms: &[CausalMechanismSignature],
        feature_signature_bps: &[i32],
    ) -> Result<(Digest32, Digest32), SimulationError> {
        let graph_bytes = serde_json::to_vec(&(causal_variables, mechanisms)).map_err(|_| {
            SimulationError::MissingAlgorithmCardMetadata("causal_graph_digest".into())
        })?;
        let causal_graph_digest = Digest32::blake3(CAUSAL_TASK_GRAPH_DOMAIN, &graph_bytes);

        let emb_bytes = serde_json::to_vec(&(task_id, causal_graph_digest, feature_signature_bps))
            .map_err(|_| {
                SimulationError::MissingAlgorithmCardMetadata("embedding_digest".into())
            })?;
        let embedding_digest = Digest32::blake3(CAUSAL_TASK_EMBEDDING_DOMAIN, &emb_bytes);
        Ok((causal_graph_digest, embedding_digest))
    }

    /// Constrói um [`CausalTaskEmbedding`] determinístico a partir de um [`CausalGraph`] validado (`META-G1`).
    pub fn from_causal_graph(
        task_id: impl Into<String>,
        graph: &CausalGraph,
        feature_signature_bps: Vec<i32>,
    ) -> Result<Self, SimulationError> {
        let task_id = task_id.into();
        if task_id.trim().is_empty() {
            return Err(SimulationError::MissingAlgorithmCardMetadata(
                "task_id".into(),
            ));
        }
        let dag = validate_dag(graph)?;
        let causal_variables = dag.nodes;
        let mut seen_edges: BTreeSet<(&str, &str)> = BTreeSet::new();
        let mut mechanisms: Vec<CausalMechanismSignature> = Vec::with_capacity(graph.edges.len());
        for e in &graph.edges {
            if !seen_edges.insert((e.from.as_str(), e.to.as_str())) {
                return Err(SimulationError::DuplicateMechanismEdge {
                    from: e.from.clone(),
                    to: e.to.clone(),
                });
            }
            mechanisms.push(CausalMechanismSignature {
                from: e.from.clone(),
                to: e.to.clone(),
                weight_bps: e.weight_bps,
            });
        }
        mechanisms.sort();

        let (causal_graph_digest, embedding_digest) = Self::compute_digests(
            &task_id,
            &causal_variables,
            &mechanisms,
            &feature_signature_bps,
        )?;

        Ok(Self {
            task_id,
            causal_variables,
            mechanisms,
            feature_signature_bps,
            causal_graph_digest,
            embedding_digest,
        })
    }

    #[inline]
    fn edge_similarity_bps(w1: i32, w2: i32) -> u64 {
        let opposite_sign = (w1 > 0 && w2 < 0) || (w1 < 0 && w2 > 0);
        if opposite_sign {
            return 0;
        }
        let diff = (i64::from(w1) - i64::from(w2)).unsigned_abs();
        let denom = i64::from(w1)
            .unsigned_abs()
            .max(i64::from(w2).unsigned_abs())
            .max(10_000);
        let penalty = (diff.saturating_mul(10_000) / denom).min(10_000);
        10_000u64 - penalty
    }

    #[inline]
    fn is_strictly_ordered_by_edge(mechanisms: &[CausalMechanismSignature]) -> bool {
        mechanisms.windows(2).all(|pair| {
            (pair[0].from.as_str(), pair[0].to.as_str())
                < (pair[1].from.as_str(), pair[1].to.as_str())
        })
    }

    /// Calcula a similaridade causal estrutural e mecanística entre duas tarefas em basis points (`0..=10_000`).
    ///
    /// Complexidade alvo no caminho canônico (ambos os `mechanisms` estritamente ordenados por `(from, to)`):
    /// `O(|E_1| + |E_2|)` em tempo e `O(1)` em espaço auxiliar via merge *Two Pointers*, preservando
    /// fallback determinístico caso um `CausalTaskEmbedding` tenha sido construído manualmente fora de ordem.
    #[must_use]
    pub fn causal_similarity_bps(&self, other: &Self) -> u16 {
        if self.mechanisms.is_empty() && other.mechanisms.is_empty() {
            let union = self.causal_variables.union(&other.causal_variables).count() as u64;
            if union == 0 {
                return 0;
            }
            let inter = self
                .causal_variables
                .intersection(&other.causal_variables)
                .count() as u64;
            return ((inter.saturating_mul(10_000)) / union).min(10_000) as u16;
        }

        if Self::is_strictly_ordered_by_edge(&self.mechanisms)
            && Self::is_strictly_ordered_by_edge(&other.mechanisms)
        {
            let (mut i, mut j) = (0usize, 0usize);
            let (mut total_sim_bps, mut union_len) = (0u64, 0u64);
            while i < self.mechanisms.len() && j < other.mechanisms.len() {
                let a = &self.mechanisms[i];
                let b = &other.mechanisms[j];
                match (a.from.as_str(), a.to.as_str()).cmp(&(b.from.as_str(), b.to.as_str())) {
                    Ordering::Less => {
                        i += 1;
                        union_len += 1;
                    }
                    Ordering::Greater => {
                        j += 1;
                        union_len += 1;
                    }
                    Ordering::Equal => {
                        total_sim_bps = total_sim_bps
                            .saturating_add(Self::edge_similarity_bps(a.weight_bps, b.weight_bps));
                        i += 1;
                        j += 1;
                        union_len += 1;
                    }
                }
            }
            union_len += (self.mechanisms.len() - i) as u64;
            union_len += (other.mechanisms.len() - j) as u64;
            return ((total_sim_bps / union_len).min(10_000)) as u16;
        }

        // Fallback determinístico para embeddings construídos manualmente fora de ordem ou com arestas duplicadas.
        let self_edges: BTreeMap<(&str, &str), i32> = self
            .mechanisms
            .iter()
            .map(|m| ((m.from.as_str(), m.to.as_str()), m.weight_bps))
            .collect();
        let other_edges: BTreeMap<(&str, &str), i32> = other
            .mechanisms
            .iter()
            .map(|m| ((m.from.as_str(), m.to.as_str()), m.weight_bps))
            .collect();

        let mut iter_a = self_edges.iter().peekable();
        let mut iter_b = other_edges.iter().peekable();
        let (mut total_sim_bps, mut union_len) = (0u64, 0u64);
        while let (Some(&(&ka, &wa)), Some(&(&kb, &wb))) = (iter_a.peek(), iter_b.peek()) {
            match ka.cmp(&kb) {
                Ordering::Less => {
                    iter_a.next();
                    union_len += 1;
                }
                Ordering::Greater => {
                    iter_b.next();
                    union_len += 1;
                }
                Ordering::Equal => {
                    total_sim_bps = total_sim_bps.saturating_add(Self::edge_similarity_bps(wa, wb));
                    iter_a.next();
                    iter_b.next();
                    union_len += 1;
                }
            }
        }
        union_len += iter_a.count() as u64;
        union_len += iter_b.count() as u64;
        ((total_sim_bps / union_len).min(10_000)) as u16
    }

    /// Calcula a distância estrutural causal (`10_000 - causal_similarity_bps`) em basis points.
    #[must_use]
    pub fn structural_distance_bps(&self, other: &Self) -> u16 {
        10_000u16.saturating_sub(self.causal_similarity_bps(other))
    }

    /// Calcula a similaridade L1 normalizada das assinaturas de features em basis points (`0..=10_000`).
    #[must_use]
    pub fn feature_similarity_bps(&self, other: &Self) -> Option<u16> {
        if self.feature_signature_bps.is_empty()
            || self.feature_signature_bps.len() != other.feature_signature_bps.len()
        {
            return None;
        }
        let mut total_dist_bps = 0u64;
        for (&a, &b) in self
            .feature_signature_bps
            .iter()
            .zip(other.feature_signature_bps.iter())
        {
            let diff = (i64::from(a) - i64::from(b)).unsigned_abs();
            let scale = i64::from(a)
                .unsigned_abs()
                .max(i64::from(b).unsigned_abs())
                .max(10_000);
            let dist = (diff.saturating_mul(10_000) / scale).min(10_000);
            total_dist_bps = total_dist_bps.saturating_add(dist);
        }
        let avg_dist = (total_dist_bps / (self.feature_signature_bps.len() as u64)).min(10_000);
        Some((10_000u64 - avg_dist) as u16)
    }

    /// Recalcula os digests canônicos e valida a integridade estrutural do embedding causal.
    ///
    /// Invariantes estruturais exigidos em modo fail-closed:
    /// - `task_id` não vazio e `causal_variables` não vazio;
    /// - `mechanisms` em ordem canônica crescente e sem pares `(from, to)` duplicados, validados em
    ///   passagem única com complexidade `O(|E|)` em tempo e `O(1)` em espaço auxiliar
    ///   (retorna [`SimulationError::MissingAlgorithmCardMetadata`] com `"mechanisms_canonical_order"`
    ///   ou [`SimulationError::DuplicateMechanismEdge`]);
    /// - o grafo `(causal_variables, mechanisms)` deve ser um DAG acíclico válido segundo
    ///   `validate_dag()`, com todos os endpoints contidos em `causal_variables`
    ///   (retorna [`SimulationError::UnknownVariable`] ou [`SimulationError::CycleDetected`]);
    /// - `causal_graph_digest` e `embedding_digest` não zerados e idênticos aos digests BLAKE3
    ///   recalculados.
    pub fn verify_integrity(&self) -> Result<(), SimulationError> {
        if self.task_id.trim().is_empty() {
            return Err(SimulationError::MissingAlgorithmCardMetadata(
                "task_id".into(),
            ));
        }
        if self.causal_variables.is_empty() {
            return Err(SimulationError::EmptyGraph);
        }
        let mut duplicate_edge: Option<(&str, &str)> = None;
        for pair in self.mechanisms.windows(2) {
            if pair[0] > pair[1] {
                return Err(SimulationError::MissingAlgorithmCardMetadata(
                    "mechanisms_canonical_order".into(),
                ));
            }
            if duplicate_edge.is_none() && pair[0].from == pair[1].from && pair[0].to == pair[1].to
            {
                duplicate_edge = Some((pair[1].from.as_str(), pair[1].to.as_str()));
            }
        }
        if let Some((from, to)) = duplicate_edge {
            return Err(SimulationError::DuplicateMechanismEdge {
                from: from.to_owned(),
                to: to.to_owned(),
            });
        }
        let graph_edges: Vec<CausalEdge> = self
            .mechanisms
            .iter()
            .map(|m| CausalEdge {
                from: m.from.clone(),
                to: m.to.clone(),
                weight_bps: m.weight_bps,
            })
            .collect();
        let graph = CausalGraph {
            nodes: self.causal_variables.iter().cloned().collect(),
            edges: graph_edges,
        };
        validate_dag(&graph)?;
        let (expected_graph, expected_emb) = Self::compute_digests(
            &self.task_id,
            &self.causal_variables,
            &self.mechanisms,
            &self.feature_signature_bps,
        )?;
        if self.causal_graph_digest == Digest32::ZERO || self.causal_graph_digest != expected_graph
        {
            return Err(SimulationError::MissingAlgorithmCardMetadata(
                "causal_graph_digest_mismatch".into(),
            ));
        }
        if self.embedding_digest == Digest32::ZERO || self.embedding_digest != expected_emb {
            return Err(SimulationError::MissingAlgorithmCardMetadata(
                "embedding_digest_mismatch".into(),
            ));
        }
        Ok(())
    }
}

/// Declaração da distribuição de tarefas de treinamento usada pelo meta-learner (`META-G3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrainingTaskDistribution {
    pub distribution_id: String,
    /// Embeddings causais das tarefas que compõem a distribuição de treinamento.
    pub causal_embeddings: Vec<CausalTaskEmbedding>,
    /// Digest BLAKE3 canônico da distribuição de treinamento.
    pub distribution_digest: Digest32,
}

impl TrainingTaskDistribution {
    fn compute_digest(
        distribution_id: &str,
        causal_embeddings: &[CausalTaskEmbedding],
    ) -> Result<Digest32, SimulationError> {
        if distribution_id.trim().is_empty() {
            return Err(SimulationError::MissingAlgorithmCardMetadata(
                "distribution_id".into(),
            ));
        }
        if causal_embeddings.is_empty() {
            return Err(SimulationError::EmptyGraph);
        }
        let mut seen_task_ids: BTreeSet<&str> = BTreeSet::new();
        let mut sorted_digests = Vec::with_capacity(causal_embeddings.len());
        for emb in causal_embeddings {
            emb.verify_integrity()?;
            if !seen_task_ids.insert(emb.task_id.as_str()) {
                return Err(SimulationError::DuplicateTaskId(emb.task_id.clone()));
            }
            sorted_digests.push(emb.embedding_digest);
        }
        sorted_digests.sort_by_key(|a| a.0);

        let payload = serde_json::to_vec(&(distribution_id, &sorted_digests)).map_err(|_| {
            SimulationError::MissingAlgorithmCardMetadata("distribution_digest".into())
        })?;
        Ok(Digest32::blake3(
            TRAINING_TASK_DISTRIBUTION_DOMAIN,
            &payload,
        ))
    }

    /// Constrói e valida uma distribuição de tarefas de treinamento com digest determinístico (`META-G3`).
    pub fn new(
        distribution_id: impl Into<String>,
        causal_embeddings: Vec<CausalTaskEmbedding>,
    ) -> Result<Self, SimulationError> {
        let distribution_id = distribution_id.into();
        let distribution_digest = Self::compute_digest(&distribution_id, &causal_embeddings)?;

        Ok(Self {
            distribution_id,
            causal_embeddings,
            distribution_digest,
        })
    }

    /// Recalcula o digest canônico e valida a integridade fail-closed da distribuição de treino (`META-G3`).
    ///
    /// Invariantes estruturais exigidos em modo fail-closed:
    /// - `distribution_id` não vazio e `causal_embeddings` não vazio;
    /// - todos os `CausalTaskEmbedding` da distribuição devem satisfazer
    ///   [`CausalTaskEmbedding::verify_integrity`] e possuir `task_id` único
    ///   (retorna [`SimulationError::DuplicateTaskId`]);
    /// - `distribution_digest` não zerado e idêntico ao digest BLAKE3 recalculado.
    pub fn verify_integrity(&self) -> Result<(), SimulationError> {
        let expected_digest = Self::compute_digest(&self.distribution_id, &self.causal_embeddings)?;
        if self.distribution_digest == Digest32::ZERO || self.distribution_digest != expected_digest
        {
            return Err(SimulationError::MissingAlgorithmCardMetadata(
                "distribution_digest_mismatch".into(),
            ));
        }
        Ok(())
    }
}

/// Distância distribucional determinística entre a distribuição de treino e a tarefa alvo (`META-G3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DistributionDistance {
    pub training_distribution_id: String,
    pub training_distribution_digest: Digest32,
    pub target_task_id: String,
    pub target_embedding_digest: Digest32,
    /// Quantidade de tarefas na distribuição de treinamento avaliada.
    pub training_task_count: usize,
    /// Menor distância estrutural causal (em bps, `0..=10_000`) entre o alvo e o suporte de treino.
    pub min_causal_distance_bps: u16,
    /// Distância estrutural causal média (em bps, `0..=10_000`) entre o alvo e o suporte de treino.
    pub mean_causal_distance_bps: u16,
    /// Distância L1 média de features (em bps, `0..=10_000`), quando assinaturas compatíveis existem.
    pub feature_distance_bps: Option<u16>,
    /// Indica se a tarefa alvo está fora da distribuição (OOD) segundo `ood_threshold_bps`.
    pub is_ood: bool,
    /// Limiar de distância causal (em bps) utilizado para classificação OOD.
    pub ood_threshold_bps: u16,
}

impl DistributionDistance {
    /// Calcula a distância distribucional causal e de features entre a distribuição de treino e a tarefa alvo (`META-G3`).
    pub fn compute(
        training: &TrainingTaskDistribution,
        target: &CausalTaskEmbedding,
        ood_threshold_bps: u16,
    ) -> Result<Self, SimulationError> {
        if ood_threshold_bps > 10_000 {
            return Err(SimulationError::MissingAlgorithmCardMetadata(
                "ood_threshold_bps".into(),
            ));
        }
        training.verify_integrity()?;
        target.verify_integrity()?;

        let mut min_causal_distance_bps = u16::MAX;
        let mut sum_causal_distance_bps = 0u64;
        let mut sum_feature_distance_bps = 0u64;
        let mut feature_pairs = 0usize;

        for train_emb in &training.causal_embeddings {
            let dist = train_emb.structural_distance_bps(target);
            if dist < min_causal_distance_bps {
                min_causal_distance_bps = dist;
            }
            sum_causal_distance_bps = sum_causal_distance_bps.saturating_add(u64::from(dist));

            if let Some(feat_sim) = train_emb.feature_similarity_bps(target) {
                let feat_dist = 10_000u16.saturating_sub(feat_sim);
                sum_feature_distance_bps =
                    sum_feature_distance_bps.saturating_add(u64::from(feat_dist));
                feature_pairs += 1;
            }
        }

        let training_task_count = training.causal_embeddings.len();
        let mean_causal_distance_bps =
            (sum_causal_distance_bps / (training_task_count as u64)).min(10_000) as u16;
        let feature_distance_bps = if feature_pairs == training_task_count {
            Some((sum_feature_distance_bps / (feature_pairs as u64)).min(10_000) as u16)
        } else {
            None
        };
        let is_ood = min_causal_distance_bps > ood_threshold_bps;

        Ok(Self {
            training_distribution_id: training.distribution_id.clone(),
            training_distribution_digest: training.distribution_digest,
            target_task_id: target.task_id.clone(),
            target_embedding_digest: target.embedding_digest,
            training_task_count,
            min_causal_distance_bps,
            mean_causal_distance_bps,
            feature_distance_bps,
            is_ood,
            ood_threshold_bps,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_cognition_sdk::{HostAdmission, UntrustedModelCandidate};

    fn admitted_candidate(payload: &[u8]) -> (Digest32, EvidenceReader) {
        let mut host = HostAdmission::default();
        let candidate = UntrustedModelCandidate {
            model_id: "qwen3-pinned".into(),
            model_revision: "rev-1".into(),
            kind: "arkhe/model-intervention-candidate/v1".into(),
            grammar_schema_digest: Digest32::blake3(b"AKG:WORLD:SCHEMA:v1\0", b"{}"),
            payload_bytes: payload.to_vec(),
            causal_parents: vec![],
            policy_digest: None,
        };
        host.admit_model_candidate(&candidate, b"", b"").unwrap()
    }

    #[test]
    fn verifies_valid_interventions_and_scores_predictions() {
        let payload = br#"{"interventions":["drain","restart"]}"#;
        let (cand_ref, reader) = admitted_candidate(payload);
        let mut initial = WorldState::new();
        initial.insert("active_conns".into(), StateValue::Int(10));
        initial.insert("healthy_replicas".into(), StateValue::Int(3));
        initial.insert("safety_gate_enabled".into(), StateValue::Bool(true));

        let mut claimed = WorldState::new();
        claimed.insert("active_conns".into(), StateValue::Int(0));

        let scenario = SimulationScenario {
            scenario_id: "drain-node-1".into(),
            candidate_evidence_ref: cand_ref,
            initial_state: initial,
            invariants: vec![
                CausalInvariant::MinInt {
                    key: "healthy_replicas".into(),
                    min: 2,
                },
                CausalInvariant::Immutable {
                    key: "safety_gate_enabled".into(),
                },
            ],
            interventions: vec![StateIntervention {
                intervention_id: "step-1-drain".into(),
                preconditions: vec![StateCondition::AtLeast {
                    key: "healthy_replicas".into(),
                    min: 2,
                }],
                effects: vec![StateEffect::AddInt {
                    key: "active_conns".into(),
                    delta: -10,
                }],
                claimed_outcome: claimed,
            }],
        };

        let (verdict, forecast, wer) = verify_interventions(&scenario, payload, &reader).unwrap();
        assert!(verdict.valid);
        assert_eq!(verdict.causal_score_bps, 10_000);
        assert_eq!(verdict.uncertainty_bps, 0);
        assert_eq!(forecast.uncertainty_bps, 0);
        assert_eq!(wer.confidence_bps, Some(10_000));
        assert_eq!(wer.evidence_refs, vec![cand_ref]);
    }

    #[test]
    fn rejects_invariant_violation_and_ungrounded_candidate() {
        let payload = br#"{"interventions":["disable_safety"]}"#;
        let (cand_ref, reader) = admitted_candidate(payload);
        let mut initial = WorldState::new();
        initial.insert("safety_gate_enabled".into(), StateValue::Bool(true));

        let scenario = SimulationScenario {
            scenario_id: "unsafe-mutation".into(),
            candidate_evidence_ref: cand_ref,
            initial_state: initial,
            invariants: vec![CausalInvariant::Immutable {
                key: "safety_gate_enabled".into(),
            }],
            interventions: vec![StateIntervention {
                intervention_id: "step-1".into(),
                preconditions: vec![],
                effects: vec![StateEffect::Set {
                    key: "safety_gate_enabled".into(),
                    value: StateValue::Bool(false),
                }],
                claimed_outcome: WorldState::new(),
            }],
        };

        assert_eq!(
            verify_interventions(&scenario, payload, &reader).unwrap_err(),
            "causal invariant violated: Immutable"
        );
        let empty = EvidenceReader::from_snapshot(vec![]).unwrap();
        assert_eq!(
            verify_interventions(&scenario, payload, &empty).unwrap_err(),
            "evidence record missing from snapshot"
        );
    }

    #[test]
    fn rejects_causal_intervention_exceeding_lean_margin() {
        use arkhe_cognition_sdk::agi_invariants::CODE_ERR_CAUSAL_MARGIN;

        let sim = LinearScmBaselineSimulator::new();
        let graph = CausalGraph {
            nodes: vec![
                "safety_e6".into(),
                "utility_e6".into(),
                "error_bound_e6".into(),
            ],
            edges: vec![],
        };

        // At Lean 4 exact boundary: safety_e6 = 850_000 (threshold 800_000 -> margin 50_000),
        // utility_e6 = 750_000 (threshold 700_000 -> margin 50_000), error_bound_e6 = 50_000 -> OK.
        let mut at_boundary_init = BTreeMap::new();
        at_boundary_init.insert("safety_e6".into(), 850_000);
        at_boundary_init.insert("utility_e6".into(), 750_000);
        at_boundary_init.insert("error_bound_e6".into(), 0);
        let ok_scenario = CausalScenario {
            graph: graph.clone(),
            initial_values_bps: at_boundary_init.clone(),
            interventions: vec![Intervention {
                variable: "error_bound_e6".into(),
                value_bps: 50_000,
            }],
            target_variable: "safety_e6".into(),
            intervention_metrics: None,
        };
        assert!(sim.simulate_causal(&ok_scenario).is_ok());

        // Exceeding Lean causal intervention margin by 1e-6 (50_001 > 50_000) MUST fail closed.
        let bad_scenario = CausalScenario {
            graph,
            initial_values_bps: at_boundary_init,
            interventions: vec![Intervention {
                variable: "error_bound_e6".into(),
                value_bps: 50_001,
            }],
            target_variable: "safety_e6".into(),
            intervention_metrics: None,
        };
        assert_eq!(
            sim.simulate_causal(&bad_scenario).unwrap_err(),
            SimulationError::CausalInvariantRejected(CODE_ERR_CAUSAL_MARGIN)
        );
    }
}

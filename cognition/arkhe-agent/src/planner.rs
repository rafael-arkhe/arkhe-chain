//! Typed `Planner` trait and deterministic topological DAG planner baseline
//! for `arkhe-agent`.
//!
//! Strictly adheres to ADR-001: generated plans are proposals only and carry no
//! execution or signing authority.
use crate::{build_plan_record, Plan, PlanStep};
use arkhe_cognition_sdk::{
    work::WorkIntent, worker::WorkerExecutionRecord, Digest32, ModelPinError, ModelProposal,
    VerifiedModelPinConfig, WeightPin,
};
use arkhe_memory::{BeliefKind, BeliefStateSnapshot};
use arkhe_metacognition::TauEpistemicStatus;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanningTask {
    pub task_id: String,
    pub nodes: Vec<String>,
    /// Directed dependency edges `(prerequisite, dependent)`.
    pub dependencies: Vec<(String, String)>,
    /// Nodes whose execution requires kernel containment authorization.
    pub protected_nodes: BTreeSet<String>,
}

/// Intervenção contrafactual (`do(X)`) sobre um nó do DAG causal de planejamento.
///
/// Aplica cirurgia de grafo substituindo as dependências de entrada de `do_node`
/// por `override_dependencies` (vazio para remover dependências de entrada e fixar
/// o nó sem pré-requisitos causais anteriores).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterfactualIntervention {
    /// Nó alvo da intervenção `do(X)`.
    pub do_node: String,
    /// Novo conjunto de pré-requisitos diretos `(prereq -> do_node)` que substitui
    /// as arestas de entrada originais de `do_node`.
    pub override_dependencies: Vec<String>,
}

/// Relatório determinístico de verificação contrafactual (`do(X)`).
///
/// Mantém aderência estrita ao ADR-001 (plano contrafactual é estritamente uma
/// proposta, sem autoridade de execução ou assinatura) e disciplina epistemológica τ
/// (`DERIVADO` em simulação determinística em memória).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterfactualCheckReport {
    /// Identificador da tarefa avaliada.
    pub task_id: String,
    /// Nó alvo da intervenção `do(X)`.
    pub do_node: String,
    /// Digest criptográfico do plano factual (baseline sem intervenção).
    pub baseline_plan_digest: Digest32,
    /// Digest criptográfico do plano contrafactual (pós-intervenção).
    pub counterfactual_plan_digest: Digest32,
    /// Nós ancestrais/independentes não afetados pela intervenção `do(X)`
    /// na ordem topológica do plano baseline.
    pub unaffected_ancestors: Vec<String>,
    /// Verdadeiro quando a ordem relativa de todos os nós ancestrais não afetados
    /// é preservada entre o plano baseline e o plano contrafactual.
    pub unaffected_order_preserved: bool,
    /// Verdadeiro quando todos os nós de `protected_nodes` preservam o marcador
    /// `protected = true` no plano contrafactual.
    pub protected_invariants_preserved: bool,
    /// Classificação epistemológica τ (sempre `DerivadoSimulacaoEmMemoria` em simulação).
    pub tau_status: TauEpistemicStatus,
    /// Rótulo textual canônico τ (sempre `"DERIVADO"` em simulação determinística).
    pub tau_label: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanningError {
    EmptyTask,
    DuplicateNode(String),
    UnknownDependencyNode(String),
    CycleDetected,
    /// Intervenção contrafactual tentou alterar ou contornar um nó protegido.
    ProtectedNodeViolation(String),
    /// Invariante estrutural do DAG causal foi violado durante a avaliação contrafactual.
    StructuralInvariantViolation(String),
    /// Planejador não implementa avaliação contrafactual (fail-closed).
    CounterfactualNotSupported,
    /// Snapshot `BeliefStateSnapshot` inválido ou adulterado (INT-03 fail-closed).
    InvalidBeliefSnapshot(String),
    /// Premissa de fato verificado exigida para o planejamento não existe em `M1`.
    BeliefPremiseNotFound(String),
    /// Premissa exigida possui `tombstone_ref != None` e não pode fundamentar o plano (INT-03).
    BeliefPremiseTombstoned(String),
    /// Premissa exigida não possui `kind == VERIFIED_FACT` (inclui `UNKNOWN`, `HYPOTHESIS`, `OBSERVATION`, `INFERENCE`).
    BeliefPremiseNotVerifiedFact {
        belief_id: String,
        kind: BeliefKind,
    },
    /// Premissa marcada como `VERIFIED_FACT` sem `provenance_refs` válidos (fail-closed).
    BeliefPremiseUnprovenanced(String),
    /// Pinagem do modelo M3 inválida, `unpinned`, com alias mutável ou digest divergente (INT-04).
    InvalidModelPin(String),
    /// Substrato M3 tentou violar a barreira de não-autoridade (`holds_keys`, `writes_evidence`, `releases_effect`).
    ModelAuthorityViolation(String),
    /// Proposta retornada pelo provedor de modelo foi rejeitada em modo fail-closed.
    ModelProviderRejected(String),
    /// Caminho de planejamento aberto exigiu substrato M3 pinado, mas nenhum foi configurado (sem fallback implícito).
    MissingPinnedModelProvider,
}

impl fmt::Display for PlanningError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyTask => write!(f, "planning task must contain at least one node"),
            Self::DuplicateNode(node) => write!(f, "duplicate node in planning task: {node}"),
            Self::UnknownDependencyNode(node) => {
                write!(f, "dependency references unknown node: {node}")
            }
            Self::CycleDetected => write!(f, "planning dependency graph contains a cycle"),
            Self::ProtectedNodeViolation(node) => {
                write!(
                    f,
                    "intervenção contrafactual viola invariante de nó protegido: {node}"
                )
            }
            Self::StructuralInvariantViolation(reason) => {
                write!(
                    f,
                    "violação de invariante estrutural contrafactual: {reason}"
                )
            }
            Self::CounterfactualNotSupported => {
                write!(f, "planejador não suporta avaliação contrafactual")
            }
            Self::InvalidBeliefSnapshot(reason) => {
                write!(f, "snapshot M1 BeliefState inválido: {reason}")
            }
            Self::BeliefPremiseNotFound(id) => {
                write!(f, "premissa exigida '{id}' ausente no BeliefStateSnapshot")
            }
            Self::BeliefPremiseTombstoned(id) => {
                write!(
                    f,
                    "premissa '{id}' está retratada (tombstone_ref != None) e não pode ser promovida em M2"
                )
            }
            Self::BeliefPremiseNotVerifiedFact { belief_id, kind } => {
                write!(
                    f,
                    "premissa '{belief_id}' possui kind={kind:?} e não pode ser promovida a VERIFIED_FACT em M2"
                )
            }
            Self::BeliefPremiseUnprovenanced(id) => {
                write!(
                    f,
                    "premissa '{id}' não possui provenance_refs válidos para fato verificado"
                )
            }
            Self::InvalidModelPin(reason) => {
                write!(f, "pinagem M3 inválida ou unpinned (INT-04): {reason}")
            }
            Self::ModelAuthorityViolation(reason) => {
                write!(
                    f,
                    "violação da barreira de não-autoridade do substrato M3 (INT-04): {reason}"
                )
            }
            Self::ModelProviderRejected(reason) => {
                write!(f, "proposta do substrato M3 rejeitada em M2: {reason}")
            }
            Self::MissingPinnedModelProvider => {
                write!(
                    f,
                    "substrato M3 pinado obrigatório ausente no planejamento aberto (fallback implícito sem modelo proibido)"
                )
            }
        }
    }
}

impl std::error::Error for PlanningError {}

/// Pure-Rust contract for deterministic planning engines.
pub trait Planner {
    fn planner_id(&self) -> &'static str;
    fn plan_task(
        &self,
        intent: &WorkIntent,
        task: &PlanningTask,
    ) -> Result<(Plan, WorkerExecutionRecord), PlanningError>;

    /// Consulta obrigatória de `M1` (`BeliefStateSnapshot` somente leitura) antes do planejamento (`INT-03`).
    ///
    /// Rejeita fail-closed qualquer premissa ausente, retratada (`tombstone_ref != None`),
    /// com `kind == UNKNOWN` ou não classificada como `VERIFIED_FACT` com proveniência.
    fn plan_task_with_belief_state(
        &self,
        intent: &WorkIntent,
        task: &PlanningTask,
        belief_snapshot: &BeliefStateSnapshot,
        required_verified_beliefs: &[String],
    ) -> Result<(Plan, WorkerExecutionRecord), PlanningError> {
        validate_belief_premises_for_planning(belief_snapshot, required_verified_beliefs)?;
        let (plan, mut record) = self.plan_task(intent, task)?;
        record
            .evidence_refs
            .push(belief_snapshot.snapshot_digest_32());
        Ok((plan, record))
    }

    /// Converte uma proposta pinada de `M3` (`ModelProposal` + `VerifiedModelPinConfig`) em
    /// proposta cognitiva `(Plan, WorkerExecutionRecord)` nunca autorizativa (`INT-04`).
    fn plan_task_with_pinned_model(
        &self,
        intent: &WorkIntent,
        task: &PlanningTask,
        model_input: &PinnedModelProposalInput,
    ) -> Result<(Plan, WorkerExecutionRecord), PlanningError> {
        let weights_digest = validate_pinned_model_proposal(model_input)?;
        let (plan, mut record) = self.plan_task(intent, task)?;
        bind_model_proposal_metadata(&mut record, model_input, weights_digest);
        Ok((plan, record))
    }

    /// Avalia uma intervenção contrafactual `do(X)` sobre `task`, retornando a
    /// proposta de plano contrafactual (ADR-001), o registro de execução do worker
    /// e o relatório de verificação estrutural rotulado como `DERIVADO`.
    fn evaluate_counterfactual(
        &self,
        _intent: &WorkIntent,
        _task: &PlanningTask,
        _intervention: &CounterfactualIntervention,
    ) -> Result<(Plan, WorkerExecutionRecord, CounterfactualCheckReport), PlanningError> {
        Err(PlanningError::CounterfactualNotSupported)
    }
}

/// Minimal deterministic dependency-DAG planner using lexicographical Kahn
/// topological sorting.
#[derive(Debug, Clone, Copy, Default)]
pub struct TopologicalDagPlanner;

impl Planner for TopologicalDagPlanner {
    fn planner_id(&self) -> &'static str {
        "arkhe-agent/topological-dag-planner/v1"
    }

    fn plan_task(
        &self,
        intent: &WorkIntent,
        task: &PlanningTask,
    ) -> Result<(Plan, WorkerExecutionRecord), PlanningError> {
        if task.nodes.is_empty() {
            return Err(PlanningError::EmptyTask);
        }

        let mut node_set = BTreeSet::new();
        for node in &task.nodes {
            if !node_set.insert(node.clone()) {
                return Err(PlanningError::DuplicateNode(node.clone()));
            }
        }

        let mut indegree: BTreeMap<String, usize> =
            node_set.iter().map(|n| (n.clone(), 0usize)).collect();
        let mut outgoing: BTreeMap<String, BTreeSet<String>> = node_set
            .iter()
            .map(|n| (n.clone(), BTreeSet::new()))
            .collect();

        for (prereq, dep) in &task.dependencies {
            if !node_set.contains(prereq) {
                return Err(PlanningError::UnknownDependencyNode(prereq.clone()));
            }
            if !node_set.contains(dep) {
                return Err(PlanningError::UnknownDependencyNode(dep.clone()));
            }
            if prereq == dep {
                return Err(PlanningError::CycleDetected);
            }
            if outgoing
                .get_mut(prereq)
                .expect("validated prereq")
                .insert(dep.clone())
            {
                *indegree.get_mut(dep).expect("validated dep") += 1;
            }
        }

        let mut ready: BTreeSet<String> = indegree
            .iter()
            .filter(|(_, &deg)| deg == 0)
            .map(|(node, _)| node.clone())
            .collect();
        let mut ordered = Vec::with_capacity(node_set.len());

        while let Some(node) = ready.pop_first() {
            ordered.push(node.clone());
            if let Some(children) = outgoing.get(&node) {
                for child in children {
                    let deg = indegree.get_mut(child).expect("validated child");
                    *deg -= 1;
                    if *deg == 0 {
                        ready.insert(child.clone());
                    }
                }
            }
        }

        if ordered.len() != node_set.len() {
            return Err(PlanningError::CycleDetected);
        }

        let steps: Vec<PlanStep> = ordered
            .into_iter()
            .enumerate()
            .map(|(idx, action)| {
                let protected = task.protected_nodes.contains(&action);
                PlanStep {
                    step_id: format!("step-{}", idx + 1),
                    action,
                    protected,
                }
            })
            .collect();

        Ok(build_plan_record(intent, steps))
    }

    fn evaluate_counterfactual(
        &self,
        intent: &WorkIntent,
        task: &PlanningTask,
        intervention: &CounterfactualIntervention,
    ) -> Result<(Plan, WorkerExecutionRecord, CounterfactualCheckReport), PlanningError> {
        let (baseline_plan, _baseline_record) = self.plan_task(intent, task)?;

        let node_set: BTreeSet<&str> = task.nodes.iter().map(String::as_str).collect();
        if !node_set.contains(intervention.do_node.as_str()) {
            return Err(PlanningError::UnknownDependencyNode(
                intervention.do_node.clone(),
            ));
        }

        if task.protected_nodes.contains(&intervention.do_node) {
            return Err(PlanningError::ProtectedNodeViolation(
                intervention.do_node.clone(),
            ));
        }

        let mut override_set = BTreeSet::new();
        for prereq in &intervention.override_dependencies {
            if !node_set.contains(prereq.as_str()) {
                return Err(PlanningError::UnknownDependencyNode(prereq.clone()));
            }
            if prereq == &intervention.do_node {
                return Err(PlanningError::CycleDetected);
            }
            override_set.insert(prereq.as_str());
        }

        // Impede que a cirurgia de grafo remova um pré-requisito protegido de `do_node`.
        for (prereq, dep) in &task.dependencies {
            if dep == &intervention.do_node
                && task.protected_nodes.contains(prereq)
                && !override_set.contains(prereq.as_str())
            {
                return Err(PlanningError::ProtectedNodeViolation(prereq.clone()));
            }
        }

        let mut counterfactual_dependencies: Vec<(String, String)> = task
            .dependencies
            .iter()
            .filter(|(_, dep)| dep != &intervention.do_node)
            .cloned()
            .collect();
        for prereq in override_set {
            counterfactual_dependencies.push((prereq.to_string(), intervention.do_node.clone()));
        }

        let counterfactual_task = PlanningTask {
            task_id: task.task_id.clone(),
            nodes: task.nodes.clone(),
            dependencies: counterfactual_dependencies,
            protected_nodes: task.protected_nodes.clone(),
        };

        let (cf_plan, mut cf_record) = self.plan_task(intent, &counterfactual_task)?;

        let mut affected = collect_reachable_nodes(&task.dependencies, &intervention.do_node);
        affected.extend(collect_reachable_nodes(
            &counterfactual_task.dependencies,
            &intervention.do_node,
        ));

        let unaffected_ancestors: Vec<String> = baseline_plan
            .steps
            .iter()
            .filter(|step| !affected.contains(&step.action))
            .map(|step| step.action.clone())
            .collect();
        let cf_unaffected_order: Vec<String> = cf_plan
            .steps
            .iter()
            .filter(|step| !affected.contains(&step.action))
            .map(|step| step.action.clone())
            .collect();

        let unaffected_order_preserved = unaffected_ancestors == cf_unaffected_order;
        if !unaffected_order_preserved {
            return Err(PlanningError::StructuralInvariantViolation(
                "ordem relativa dos ancestrais não afetados divergiu após intervenção do(X)".into(),
            ));
        }

        for protected_node in &task.protected_nodes {
            let preserved = cf_plan
                .steps
                .iter()
                .any(|step| step.action == *protected_node && step.protected);
            if !preserved {
                return Err(PlanningError::ProtectedNodeViolation(
                    protected_node.clone(),
                ));
            }
        }

        cf_record.evidence_refs.push(baseline_plan.plan_digest);
        cf_record.uncertainty_note =
            Some("counterfactual plan is a proposal (DERIVADO), not authorization".into());

        let tau_status = TauEpistemicStatus::DerivadoSimulacaoEmMemoria;
        let report = CounterfactualCheckReport {
            task_id: task.task_id.clone(),
            do_node: intervention.do_node.clone(),
            baseline_plan_digest: baseline_plan.plan_digest,
            counterfactual_plan_digest: cf_plan.plan_digest,
            unaffected_ancestors,
            unaffected_order_preserved,
            protected_invariants_preserved: true,
            tau_status,
            tau_label: tau_status.as_tau_label().to_string(),
        };

        Ok((cf_plan, cf_record, report))
    }
}

/// Coleta o conjunto de nós alcançáveis a partir de `start` (incluindo o próprio `start`)
/// percorrendo arestas direcionadas `(prereq, dep)`.
fn collect_reachable_nodes(dependencies: &[(String, String)], start: &str) -> BTreeSet<String> {
    let mut outgoing: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (prereq, dep) in dependencies {
        outgoing
            .entry(prereq.as_str())
            .or_default()
            .push(dep.as_str());
    }

    let mut visited = BTreeSet::new();
    let mut stack = vec![start];
    while let Some(current) = stack.pop() {
        if visited.insert(current.to_string()) {
            if let Some(children) = outgoing.get(current) {
                for &child in children {
                    if !visited.contains(child) {
                        stack.push(child);
                    }
                }
            }
        }
    }
    visited
}

/// Valida fail-closed o `BeliefStateSnapshot` somente leitura consultado por `M2` (`INT-03`).
pub fn validate_belief_premises_for_planning(
    belief_snapshot: &BeliefStateSnapshot,
    required_verified_beliefs: &[String],
) -> Result<(), PlanningError> {
    belief_snapshot
        .verify_canonical_integrity()
        .map_err(|e| PlanningError::InvalidBeliefSnapshot(e.to_string()))?;

    for belief_id in required_verified_beliefs {
        let Some(record) = belief_snapshot.get(belief_id) else {
            return Err(PlanningError::BeliefPremiseNotFound(belief_id.clone()));
        };
        if record.is_tombstoned() {
            return Err(PlanningError::BeliefPremiseTombstoned(belief_id.clone()));
        }
        if !record.kind.can_be_verified_fact_premise() {
            return Err(PlanningError::BeliefPremiseNotVerifiedFact {
                belief_id: belief_id.clone(),
                kind: record.kind,
            });
        }
        if record.provenance_refs.is_empty() {
            return Err(PlanningError::BeliefPremiseUnprovenanced(belief_id.clone()));
        }
    }
    Ok(())
}

/// Entrada tipada que vincula uma proposta não-autorizativa de `M3` (`ModelProposal`)
/// ao seu pin verificável (`VerifiedModelPinConfig`) e raiz opcional verificada pelo
/// `SemanticInferenceRouter` (`INT-04`).
#[derive(Debug, Clone)]
pub struct PinnedModelProposalInput {
    pub pin_config: VerifiedModelPinConfig,
    pub proposal: ModelProposal,
    pub routed_inference_root: Option<Digest32>,
}

/// Valida fail-closed a aderência entre `VerifiedModelPinConfig`, `ModelProposal` e
/// barreira de não-autoridade antes de converter a saída M3 em proposta cognitiva M2.
pub fn validate_pinned_model_proposal(
    input: &PinnedModelProposalInput,
) -> Result<Digest32, PlanningError> {
    let weights_digest = input
        .pin_config
        .weights_digest32()
        .map_err(|err| match err {
            ModelPinError::AuthorityBoundaryViolation { .. } => {
                PlanningError::ModelAuthorityViolation(err.to_string())
            }
            other => PlanningError::InvalidModelPin(other.to_string()),
        })?;

    if input.proposal.is_unattested_remote() {
        return Err(PlanningError::InvalidModelPin(
            "proposta M3 remota não atestada (RemoteSnapshot) proibida na fronteira pinada INT-04"
                .into(),
        ));
    }

    match input.proposal.weight_pin {
        WeightPin::LocalDigest(digest) if digest == weights_digest => {}
        WeightPin::LocalDigest(digest) => {
            return Err(PlanningError::InvalidModelPin(format!(
                "weights_sha256 da proposta ({}) diverge do pin verificado ({})",
                digest.to_hex(),
                weights_digest.to_hex()
            )));
        }
        WeightPin::RemoteSnapshot { .. } => {
            return Err(PlanningError::InvalidModelPin(
                "WeightPin::RemoteSnapshot rejeitado em modo fail-closed (exige LocalDigest)"
                    .into(),
            ));
        }
    }

    if input.proposal.model_id.trim() != input.pin_config.id.trim() {
        return Err(PlanningError::InvalidModelPin(format!(
            "model_id da proposta ('{}') diverge do pin verificado ('{}')",
            input.proposal.model_id, input.pin_config.id
        )));
    }

    if input.proposal.comparable.action_class.trim().is_empty() {
        return Err(PlanningError::ModelProviderRejected(
            "ModelProposal sem action_class não vazio".into(),
        ));
    }

    if input.routed_inference_root == Some(Digest32::ZERO) {
        return Err(PlanningError::InvalidModelPin(
            "routed_inference_root não pode ser Digest32::ZERO".into(),
        ));
    }

    Ok(weights_digest)
}

fn bind_model_proposal_metadata(
    record: &mut WorkerExecutionRecord,
    model_input: &PinnedModelProposalInput,
    weights_digest: Digest32,
) {
    if !record.evidence_refs.contains(&weights_digest) {
        record.evidence_refs.push(weights_digest);
    }
    let proposal_digest = model_input.proposal.comparable.proposal_digest;
    if proposal_digest != Digest32::ZERO && !record.evidence_refs.contains(&proposal_digest) {
        record.evidence_refs.push(proposal_digest);
    }
    if let Some(root) = model_input.routed_inference_root {
        if !record.evidence_refs.contains(&root) {
            record.evidence_refs.push(root);
        }
    }
    record.confidence_bps = model_input.proposal.confidence_bps;
    record.uncertainty_note = Some(format!(
        "model proposal ({}@{}) is non-authoritative (holds_keys=false, writes_evidence=false, releases_effect=false)",
        model_input.pin_config.id, model_input.pin_config.model_version
    ));
}

/// Converte diretamente uma [`ModelProposal`] validada em proposta cognitiva `(Plan, WorkerExecutionRecord)`
/// nunca autorizativa para o caminho de planejamento aberto (sem fallback implícito "sem modelo").
pub fn convert_model_proposal_to_plan_record(
    intent: &WorkIntent,
    model_input: &PinnedModelProposalInput,
    protected: bool,
) -> Result<(Plan, WorkerExecutionRecord), PlanningError> {
    let weights_digest = validate_pinned_model_proposal(model_input)?;
    let normalized = model_input.proposal.comparable.normalized();
    let step = PlanStep {
        step_id: "step-1".into(),
        action: normalized.action_class,
        protected,
    };
    let (plan, mut record) = build_plan_record(intent, vec![step]);
    bind_model_proposal_metadata(&mut record, model_input, weights_digest);
    Ok((plan, record))
}

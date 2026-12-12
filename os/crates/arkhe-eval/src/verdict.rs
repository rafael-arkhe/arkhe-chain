#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CriterionId(pub u32);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CriterionStatus {
    pub id: CriterionId,
    pub passed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompositionResult {
    pub a: u16,
    pub b: u16,
    pub success: bool,
}

#[derive(Debug, Clone)]
pub struct EvalVerdict {
    pub passed: bool,
    pub failed_criteria: Vec<CriterionId>,
    pub criteria: Vec<CriterionStatus>,
    pub agent_coverage: AgentCoverage,
    pub composition_results: Vec<CompositionResult>,
}

#[derive(Debug, Clone)]
pub struct AgentCoverage {
    pub total_agents: u32,
    pub fresh_agents: u32,
    pub with_valid_poc: u32,
    pub with_invalid_poc: u32,
    pub compositions_tested: u32,
}

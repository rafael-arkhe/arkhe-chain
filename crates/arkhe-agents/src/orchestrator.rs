use crate::agent::{AgentContext, AgentVerdict, CompositeAgent, InvariantAgent, Tool};
use std::collections::HashMap;
use std::time::Duration;

pub struct Budget {
    pub max_wall_time: Duration,
    pub per_archetype: HashMap<Tool, Duration>,
}

pub struct OrchestratorReport {
    pub verdicts: Vec<AgentVerdict>,
}

impl OrchestratorReport {
    pub fn from_verdicts(verdicts: Vec<AgentVerdict>) -> Self {
        Self { verdicts }
    }
}

pub struct AgentOrchestrator {
    agents: Vec<Box<dyn InvariantAgent>>,
    _compositions: Vec<CompositeAgent>,
    budget: Budget,
}

impl AgentOrchestrator {
    pub fn new(
        agents: Vec<Box<dyn InvariantAgent>>,
        compositions: Vec<CompositeAgent>,
        budget: Budget,
    ) -> Self {
        Self {
            agents,
            _compositions: compositions,
            budget,
        }
    }

    pub fn run(&self, ctx: &AgentContext, now: u64) -> OrchestratorReport {
        let fresh: Vec<_> = self.agents.iter().filter(|a| a.is_fresh(now)).collect();

        let mut sorted = fresh;
        sorted.sort_by_key(|a| std::cmp::Reverse(a.severity()));

        let mut verdicts = Vec::new();
        for agent in sorted {
            // budget checking logic simplified
            if self
                .budget
                .per_archetype
                .contains_key(&agent.primary_tool())
            {
                verdicts.push(agent.evaluate(ctx));
            }
        }

        // M7 compositions
        // For now just skipping the evaluation step of composite as there's no `evaluate_if_both_present` yet
        // In a real implementation this would check if both a and b were executed, then compose.

        OrchestratorReport::from_verdicts(verdicts)
    }
}

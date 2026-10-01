#![deny(unsafe_code)]

use arkhe_replay::{record_hash, ReplayCache, ReplayEntry, ReplayError};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum E2eError {
    #[error("replay: {0}")]
    Replay(#[from] ReplayError),
    #[error("agente falhou: {0}")]
    AgentFailed(String),
    #[error("teste sem passos")]
    EmptyTest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionResult {
    pub action_hash: [u8; 32],
    pub output: String,
    pub from_replay: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssertionResult {
    pub description: String,
    pub passed: bool,
    pub diagnostic: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Step {
    AgentAction {
        description: String,
        hash: [u8; 32],
        from_replay: bool,
    },
    Assertion {
        description: String,
        result: AssertionResult,
    },
}

#[async_trait::async_trait]
pub trait AgentExecutor: Send + Sync + std::fmt::Debug {
    async fn execute(&self, description: &str) -> Result<String, E2eError>;
    fn name(&self) -> &str;
}

#[derive(Debug, Default)]
pub struct EchoAgent;

#[async_trait::async_trait]
impl AgentExecutor for EchoAgent {
    async fn execute(&self, description: &str) -> Result<String, E2eError> {
        Ok(format!("echo: {description}"))
    }

    fn name(&self) -> &str {
        "echo"
    }
}

pub trait AssertionChecker: Send + Sync + std::fmt::Debug {
    fn check(&self, description: &str, context: &str) -> AssertionResult;
}

#[derive(Debug)]
pub struct SubstringChecker {
    pub expected: String,
}

impl AssertionChecker for SubstringChecker {
    fn check(&self, description: &str, context: &str) -> AssertionResult {
        let passed = context.contains(&self.expected);
        AssertionResult {
            description: description.to_string(),
            passed,
            diagnostic: if passed {
                None
            } else {
                Some(format!("esperado '{0}' em '{1}'", self.expected, context))
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestReport {
    pub test_name: String,
    pub steps: Vec<Step>,
    pub passed: bool,
    pub record_hash: [u8; 32],
    pub replay_hits: usize,
}

#[derive(Debug)]
pub struct TestRun {
    name: String,
    cache: ReplayCache<String>,
    steps: Vec<Step>,
    replay_hits: usize,
}

impl TestRun {
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self::with_cache_size(name, 1024)
    }

    #[must_use]
    pub fn with_cache_size(name: impl Into<String>, cache_size: usize) -> Self {
        Self {
            name: name.into(),
            cache: ReplayCache::new(cache_size),
            steps: Vec::new(),
            replay_hits: 0,
        }
    }

    #[must_use]
    pub fn cache(&self) -> &ReplayCache<String> {
        &self.cache
    }

    pub fn cache_mut(&mut self) -> &mut ReplayCache<String> {
        &mut self.cache
    }

    #[must_use]
    pub fn step_count(&self) -> usize {
        self.steps.len()
    }

    pub async fn agent_act<E: AgentExecutor>(
        &mut self,
        description: &str,
        executor: &E,
    ) -> Result<ActionResult, E2eError> {
        let hash = record_hash(description.as_bytes());
        let now = now_ns();

        let cached = self.cache.get(&hash, now)?.map(|e| e.value.clone());

        if let Some(output) = cached {
            self.replay_hits += 1;
            self.steps.push(Step::AgentAction {
                description: description.to_string(),
                hash,
                from_replay: true,
            });
            return Ok(ActionResult {
                action_hash: hash,
                output,
                from_replay: true,
            });
        }

        let output = executor
            .execute(description)
            .await
            .map_err(|e| E2eError::AgentFailed(e.to_string()))?;

        self.cache
            .insert(ReplayEntry::permanent(hash, output.clone(), now))?;
        self.steps.push(Step::AgentAction {
            description: description.to_string(),
            hash,
            from_replay: false,
        });
        Ok(ActionResult {
            action_hash: hash,
            output,
            from_replay: false,
        })
    }

    pub fn assert<C: AssertionChecker>(&mut self, description: &str, context: &str, checker: &C) {
        let result = checker.check(description, context);
        self.steps.push(Step::Assertion {
            description: description.to_string(),
            result,
        });
    }

    pub fn finish(self) -> Result<TestReport, E2eError> {
        if self.steps.is_empty() {
            return Err(E2eError::EmptyTest);
        }

        let passed = self.steps.iter().all(|s| match s {
            Step::AgentAction { .. } => true,
            Step::Assertion { result, .. } => result.passed,
        });

        let mut h = blake3::Hasher::new_derive_key("arkhe-e2e-report-v1");
        h.update(self.name.as_bytes());
        for step in &self.steps {
            match step {
                Step::AgentAction {
                    hash, from_replay, ..
                } => {
                    h.update(hash);
                    h.update(&[u8::from(*from_replay)]);
                }
                Step::Assertion { result, .. } => {
                    h.update(result.description.as_bytes());
                    h.update(&[u8::from(result.passed)]);
                }
            }
        }
        let record_hash = *h.finalize().as_bytes();

        Ok(TestReport {
            test_name: self.name,
            steps: self.steps,
            passed,
            record_hash,
            replay_hits: self.replay_hits,
        })
    }
}

fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn action_hash_non_null() {
        let mut run = TestRun::new("t1");
        let result = run.agent_act("click button", &EchoAgent).await.unwrap();
        assert_ne!(result.action_hash, [0u8; 32]);
    }

    #[tokio::test]
    async fn assertion_is_deterministic() {
        let mut run = TestRun::new("t2");
        let checker = SubstringChecker {
            expected: "hello".into(),
        };
        run.assert("contains hello", "hello world", &checker);
        let report = run.finish().unwrap();
        assert!(report.passed);
    }

    #[tokio::test]
    async fn replay_uses_cache() {
        let mut run = TestRun::new("t3");
        let r1 = run.agent_act("action", &EchoAgent).await.unwrap();
        assert!(!r1.from_replay);

        let r2 = run.agent_act("action", &EchoAgent).await.unwrap();
        assert!(r2.from_replay);
        assert_eq!(r1.output, r2.output);
    }

    #[tokio::test]
    async fn failed_assertion_reflected_in_report() {
        let mut run = TestRun::new("t4");
        let checker = SubstringChecker {
            expected: "present".into(),
        };
        run.assert("must contain present", "absent", &checker);
        let report = run.finish().unwrap();
        assert!(!report.passed);
    }

    #[tokio::test]
    async fn report_has_hash() {
        let mut run = TestRun::new("t5");
        run.agent_act("action", &EchoAgent).await.unwrap();
        let report = run.finish().unwrap();
        assert_ne!(report.record_hash, [0u8; 32]);
    }

    #[tokio::test]
    async fn empty_test_rejected() {
        let run = TestRun::new("empty");
        assert!(matches!(run.finish().unwrap_err(), E2eError::EmptyTest));
    }

    #[tokio::test]
    async fn replay_hits_counted_in_report() {
        let mut run = TestRun::new("counted");
        run.agent_act("action", &EchoAgent).await.unwrap();
        run.agent_act("action", &EchoAgent).await.unwrap();
        run.agent_act("action", &EchoAgent).await.unwrap();
        let report = run.finish().unwrap();
        assert_eq!(report.replay_hits, 2);
    }

    #[tokio::test]
    async fn with_cache_size_respected() {
        let run = TestRun::with_cache_size("small", 2);
        assert_eq!(run.cache().capacity(), 2);
    }
}

pub mod budget;
pub mod orchestrator;

#[cfg(test)]
mod tests {
    use super::budget::*;
    use super::orchestrator::*;

    #[test]
    fn test_ai_core() {
        let budget = AIResourceBudget::default_budget();
        assert_eq!(budget.max_tokens, 4096);

        let orch = FailClosedOrchestrator::default();
        assert_eq!(orch.lock_points, 4);

        let req = b"valid_request";
        assert!(orch.execute(req).is_ok());
        assert!(orch.execute(b"").is_err());
    }
}

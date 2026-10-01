pub mod policy;

#[cfg(test)]
mod tests {
    use super::policy::*;

    #[test]
    fn test_policy_engine() {
        let mut engine = PolicyEngine::default();
        engine.apply_hotfix("HF-001");
        assert_eq!(engine.active_hotfixes.len(), 1);
        assert_eq!(engine.active_hotfixes[0], "HF-001");
    }
}

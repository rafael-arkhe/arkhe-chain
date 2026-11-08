pub mod backend;
pub mod plan;
pub mod verify;

#[cfg(test)]
mod tests {
    use super::plan::*;
    use super::verify::*;

    #[test]
    fn test_boot() {
        let plan = BootPlan {
            modules_to_load: vec!["core".into(), "network".into()],
        };
        assert_eq!(plan.modules_to_load.len(), 2);
        assert!(verify_boot_environment().is_err());
    }
}

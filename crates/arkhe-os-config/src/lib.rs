pub mod parser;
pub mod validator;

#[cfg(test)]
mod tests {
    use crate::parser::parse_env;
    use crate::validator::validate_config;
    use arkhe_os_core::config::BuildConfig;

    #[test]
    fn test_parse_and_validate_config() {
        let cfg = parse_env().unwrap();
        assert!(!cfg.trust_anchor.is_empty());
        assert!(validate_config(&cfg).is_ok());

        let invalid_cfg = BuildConfig {
            trust_anchor: "".into(),
            disk_budget_bytes: 0,
        };
        assert!(validate_config(&invalid_cfg).is_err());
    }
}

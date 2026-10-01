pub mod dependency;
pub mod manifest;
pub mod squashfs;

#[cfg(test)]
mod tests {
    use crate::dependency::resolve_dfs_tricolor;
    use crate::manifest::ModuleManifest;
    use crate::squashfs::verify_squashfs_header;
    use std::collections::HashMap;

    #[test]
    fn test_modules() {
        let manifest = ModuleManifest {
            name: "test-mod".into(),
            version: "1.0.0".into(),
            dependencies: vec!["dep1".into()],
        };
        assert_eq!(manifest.name, "test-mod");

        let mut deps = HashMap::new();
        deps.insert("modA".into(), vec!["modB".into()]);
        let nodes = vec!["modA".to_string()];
        let resolved = resolve_dfs_tricolor(&nodes, &deps).unwrap();
        assert_eq!(resolved, vec!["modB", "modA"]);

        assert!(verify_squashfs_header(b"hsqs_header_data").is_ok());
        assert!(verify_squashfs_header(b"bad_data").is_err());
    }
}

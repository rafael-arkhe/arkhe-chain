use arkhe_telemetry::{HTTP_SPAN_ATTRIBUTES, JSON_LOG_FIELDS};
use std::path::Path;

fn extract_const_array(source: &str, const_name: &str) -> Vec<String> {
    let marker = format!("pub const {const_name}: &[&str] = &[");
    let start = source
        .find(&marker)
        .unwrap_or_else(|| panic!("missing {const_name} definition"));
    let rest = &source[start + marker.len()..];
    let end = rest
        .find("];")
        .unwrap_or_else(|| panic!("unterminated {const_name} definition"));
    rest[..end]
        .split('"')
        .skip(1)
        .step_by(2)
        .map(ToString::to_string)
        .collect()
}

#[test]
fn telemetry_schema_conforms_across_workspaces() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.parent().unwrap().parent().unwrap();

    let expected_log_fields: Vec<String> = JSON_LOG_FIELDS.iter().map(|s| s.to_string()).collect();
    let expected_http_attrs: Vec<String> = HTTP_SPAN_ATTRIBUTES
        .iter()
        .map(|s| s.to_string())
        .collect();

    // Always verify in-repo workspaces (arkhe-chain root, packaging/core, solana).
    let in_repo_modules = [
        repo_root.join("orchestration/arkhe-telemetry/src/lib.rs"),
        repo_root.join("packaging/core/crates/arkhe-platform/src/telemetry.rs"),
        repo_root.join("solana/crates/arkhe-provenance-mcp/src/telemetry.rs"),
    ];
    for path in &in_repo_modules {
        let src = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        assert_eq!(
            extract_const_array(&src, "JSON_LOG_FIELDS"),
            expected_log_fields,
            "JSON_LOG_FIELDS mismatch in {}",
            path.display()
        );
        assert_eq!(
            extract_const_array(&src, "HTTP_SPAN_ATTRIBUTES"),
            expected_http_attrs,
            "HTTP_SPAN_ATTRIBUTES mismatch in {}",
            path.display()
        );
    }

    // Also verify sibling repositories when checked out side-by-side (e.g. /app/*).
    if let Some(workspace_parent) = repo_root.parent() {
        let sibling_modules = [
            workspace_parent.join("arkhe-os/crates/arkhe-os-core/src/telemetry.rs"),
            workspace_parent
                .join("quadratic-agi/arkhe-jules/crates/arkhe-jules-daemon/src/telemetry.rs"),
        ];
        for path in &sibling_modules {
            if path.is_file() {
                let src = std::fs::read_to_string(path)
                    .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
                assert_eq!(
                    extract_const_array(&src, "JSON_LOG_FIELDS"),
                    expected_log_fields,
                    "JSON_LOG_FIELDS mismatch in {}",
                    path.display()
                );
                assert_eq!(
                    extract_const_array(&src, "HTTP_SPAN_ATTRIBUTES"),
                    expected_http_attrs,
                    "HTTP_SPAN_ATTRIBUTES mismatch in {}",
                    path.display()
                );
            }
        }
    }

    // Verify contract document mentions all canonical fields and attributes.
    let contract = std::fs::read_to_string(repo_root.join("docs/observability/TELEMETRY_CONTRACT.md"))
        .expect("missing docs/observability/TELEMETRY_CONTRACT.md");
    for field in JSON_LOG_FIELDS {
        assert!(
            contract.contains(field),
            "contract missing JSON log field {field}"
        );
    }
    for attr in HTTP_SPAN_ATTRIBUTES {
        assert!(
            contract.contains(attr),
            "contract missing HTTP span attribute {attr}"
        );
    }
}

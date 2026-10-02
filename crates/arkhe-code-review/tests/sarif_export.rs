use arkhe_code_review::export::sarif::{export_to_sarif, Evidence, Finding};

#[test]
fn test_sarif_export_schema_validity() {
    let findings = vec![Finding {
        rule: "SEC-001".to_string(),
        severity: "warning".to_string(),
        evidence: Evidence {
            file: "src/main.rs".to_string(),
            line: 42,
            snippet: "let x = unwrap();".to_string(),
        },
        provenance: "static-analysis-v1".to_string(),
        message: "Potential panic from unwrap".to_string(),
    }];

    let report = export_to_sarif(&findings);
    assert_eq!(report.version, "2.1.0");
    assert_eq!(report.runs.len(), 1);

    let res = &report.runs[0].results[0];
    assert_eq!(res.rule_id, "SEC-001");
    assert_eq!(res.level, "warning");
    assert_eq!(
        res.locations[0].physical_location.artifact_location.uri,
        "src/main.rs"
    );
    assert_eq!(
        res.locations[0].physical_location.region.start_line,
        42
    );
    assert_eq!(
        res.locations[0].physical_location.region.snippet.text,
        "let x = unwrap();"
    );
    assert_eq!(res.properties.provenance, "static-analysis-v1");
}

//! Suíte de conformidade F1 para o crate `usf-contracts`.
//!
//! Valida:
//! - Os 4 vetores de referência `USF-CANON-1` (`FX-001`..`FX-004`) com tamanho exato e SHA-256;
//! - Rejeição fail-closed de campos desconhecidos (`serde(deny_unknown_fields)`);
//! - Testes negativos `XCT-CANON-001..005`, `XCT-ID-001..005`, `XCT-STATE-001..006`,
//!   `XCT-DEP-001..007` e `XCI-08`.

use std::collections::BTreeSet;
use usf_contracts::{
    is_canonical_lab_id, parse_strict_json_value, validate_dependency_graph, ArtifactDescriptor,
    ComponentDeclaration, ComponentLifecycleState, DependencyEdge, DependencyFailureBehavior,
    DependencyType, EvidenceRecord, EvidenceResult, ExecutionObservationState,
    MutationOperationState, PolicyDecision, PrincipalId, PrincipalType, UsfContractError,
    CANONICAL_LAB_IDS,
};

#[test]
fn fx_001_component_declaration_matches_reference_vector_and_reordered_keys() {
    let raw_unordered = r#"{
        "trust_domain": "usf://execution",
        "component_version": "1.0.0",
        "schema_version": "1",
        "kind": "COMPONENT_DECLARATION",
        "component_id": "USF-CORE-001"
    }"#;

    let decl = ComponentDeclaration::from_strict_json(raw_unordered).expect("FX-001 válido");
    let canonical = decl.canonical_json().expect("JCS válido");
    assert_eq!(
        canonical,
        r#"{"component_id":"USF-CORE-001","component_version":"1.0.0","kind":"COMPONENT_DECLARATION","schema_version":"1","trust_domain":"usf://execution"}"#
    );
    assert_eq!(canonical.len(), 144);
    assert_eq!(
        decl.digest_sha256().expect("digest válido"),
        "940e9b265524bee68a38ca88616b16a47b300626ee45af776c903163ee2b14a7"
    );

    // XCT-CANON-001: propriedades em ordem diferente devem produzir exatamente o mesmo digest.
    let raw_canonical_order = r#"{"component_id":"USF-CORE-001","component_version":"1.0.0","kind":"COMPONENT_DECLARATION","schema_version":"1","trust_domain":"usf://execution"}"#;
    let decl2 = ComponentDeclaration::from_strict_json(raw_canonical_order).expect("FX-001 ordem");
    assert_eq!(
        decl.digest_sha256().unwrap(),
        decl2.digest_sha256().unwrap()
    );
}

#[test]
fn fx_002_artifact_descriptor_matches_reference_vector() {
    let raw = r#"{
        "size_bytes": 4096,
        "schema_version": "1",
        "media_type": "application/octet-stream",
        "digest_algorithm": "SHA-256",
        "component_id": "USF-FND-001",
        "artifact_id": "usf://project/demo/artifact/sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    }"#;

    let artifact = ArtifactDescriptor::from_strict_json(raw).expect("FX-002 válido");
    let canonical = artifact.canonical_json().expect("JCS válido");
    assert_eq!(
        canonical,
        r#"{"artifact_id":"usf://project/demo/artifact/sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","component_id":"USF-FND-001","digest_algorithm":"SHA-256","media_type":"application/octet-stream","schema_version":"1","size_bytes":4096}"#
    );
    assert_eq!(canonical.len(), 254);
    assert_eq!(
        artifact.digest_sha256().expect("digest válido"),
        "33535dcb488ef131d7fc6055f13081246c5ba10a551af046fa303b9f10502248"
    );
}

#[test]
fn fx_003_policy_decision_matches_reference_vector() {
    let raw = r#"{
        "schema_version": "1",
        "resource_scope": {
            "project_id": "demo",
            "artifact_id": "artifact-demo-001"
        },
        "principal_id": "usf://execution/COMPONENT/USF-CORE-001",
        "policy_id": "USF-POLICY-001",
        "decision": "ALLOW",
        "capabilities": ["artifact.read", "artifact.verify"]
    }"#;

    let policy = PolicyDecision::from_strict_json(raw).expect("FX-003 válido");
    let canonical = policy.canonical_json().expect("JCS válido");
    assert_eq!(
        canonical,
        r#"{"capabilities":["artifact.read","artifact.verify"],"decision":"ALLOW","policy_id":"USF-POLICY-001","principal_id":"usf://execution/COMPONENT/USF-CORE-001","resource_scope":{"artifact_id":"artifact-demo-001","project_id":"demo"},"schema_version":"1"}"#
    );
    assert_eq!(canonical.len(), 250);
    assert_eq!(
        policy.digest_sha256().expect("digest válido"),
        "ef8cd56ccc798e03554a9fb49dab835976ae9420349195ae313abbeb53388677"
    );
}

#[test]
fn fx_004_evidence_record_matches_reference_vector() {
    let raw = r#"{
        "verifier_principal_id": "usf://verification/VERIFIER/verifier-001",
        "subject": {
            "artifact_id": "artifact-demo-001",
            "artifact_digest": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        },
        "schema_version": "1",
        "result": "PASS",
        "execution_id": "USF-EXECUTION-001",
        "evidence_id": "USF-EVIDENCE-001"
    }"#;

    let evidence = EvidenceRecord::from_strict_json(raw).expect("FX-004 válido");
    assert_eq!(evidence.result, EvidenceResult::Pass);
    let canonical = evidence.canonical_json().expect("JCS válido");
    assert_eq!(
        canonical,
        r#"{"evidence_id":"USF-EVIDENCE-001","execution_id":"USF-EXECUTION-001","result":"PASS","schema_version":"1","subject":{"artifact_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","artifact_id":"artifact-demo-001"},"verifier_principal_id":"usf://verification/VERIFIER/verifier-001"}"#
    );
    assert_eq!(canonical.len(), 304);
    assert_eq!(
        evidence.digest_sha256().expect("digest válido"),
        "7a101120cd0fb672bdc9254667116702bca6072c6873d07ee0c4ac2c4d5bd2ec"
    );
}

#[test]
fn deny_unknown_fields_fails_closed_on_all_f1_contracts() {
    let bad_decl = r#"{"component_id":"USF-CORE-001","component_version":"1.0.0","kind":"COMPONENT_DECLARATION","schema_version":"1","trust_domain":"usf://execution","extra_field":true}"#;
    assert!(matches!(
        ComponentDeclaration::from_strict_json(bad_decl),
        Err(UsfContractError::JsonSyntax(_))
    ));

    let bad_artifact = r#"{"artifact_id":"usf://project/demo/artifact/sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","component_id":"USF-FND-001","digest_algorithm":"SHA-256","media_type":"application/octet-stream","schema_version":"1","size_bytes":4096,"rogue":1}"#;
    assert!(matches!(
        ArtifactDescriptor::from_strict_json(bad_artifact),
        Err(UsfContractError::JsonSyntax(_))
    ));

    let bad_policy = r#"{"capabilities":["artifact.read"],"decision":"ALLOW","policy_id":"USF-POLICY-001","principal_id":"usf://execution/COMPONENT/USF-CORE-001","resource_scope":{"artifact_id":"artifact-demo-001","project_id":"demo","extra":"nope"},"schema_version":"1"}"#;
    assert!(matches!(
        PolicyDecision::from_strict_json(bad_policy),
        Err(UsfContractError::JsonSyntax(_))
    ));

    let bad_evidence = r#"{"evidence_id":"USF-EVIDENCE-001","execution_id":"USF-EXECUTION-001","result":"PASS","schema_version":"1","subject":{"artifact_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","artifact_id":"artifact-demo-001"},"verifier_principal_id":"usf://verification/VERIFIER/verifier-001","unexpected":"field"}"#;
    assert!(matches!(
        EvidenceRecord::from_strict_json(bad_evidence),
        Err(UsfContractError::JsonSyntax(_))
    ));
}

#[test]
fn xct_canon_negative_vectors_reject_duplicates_non_nfc_floats_and_unsafe_ints() {
    // XCT-CANON-002: campo duplicado deve ser rejeitado.
    let dup = r#"{"component_id":"USF-CORE-001","component_id":"USF-CORE-002","component_version":"1.0.0","kind":"COMPONENT_DECLARATION","schema_version":"1","trust_domain":"usf://execution"}"#;
    assert!(matches!(
        ComponentDeclaration::from_strict_json(dup),
        Err(UsfContractError::DuplicateJsonKey { ref key, .. }) if key == "component_id"
    ));

    // XCT-CANON-003: string fora de NFC ("e" + U+0301 combinante) deve ser rejeitada sem normalizar.
    let non_nfc = "{\"component_id\":\"USF-CORE-001\",\"component_version\":\"1.0.0\",\"description\":\"cafe\u{0301}\",\"kind\":\"COMPONENT_DECLARATION\",\"schema_version\":\"1\",\"trust_domain\":\"usf://execution\"}";
    assert!(matches!(
        ComponentDeclaration::from_strict_json(non_nfc),
        Err(UsfContractError::NonNfcString { .. })
    ));

    // XCT-CANON-004: número fracionário em campo inteiro deve ser rejeitado.
    let float_size = r#"{"artifact_id":"usf://project/demo/artifact/sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","component_id":"USF-FND-001","digest_algorithm":"SHA-256","media_type":"application/octet-stream","schema_version":"1","size_bytes":4096.5}"#;
    assert!(matches!(
        ArtifactDescriptor::from_strict_json(float_size),
        Err(UsfContractError::ForbiddenFloat { .. })
    ));

    // XCT-CANON-005: inteiro fora do intervalo seguro (2^53 = 9007199254740992) deve ser rejeitado.
    let unsafe_int = r#"{"artifact_id":"usf://project/demo/artifact/sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","component_id":"USF-FND-001","digest_algorithm":"SHA-256","media_type":"application/octet-stream","schema_version":"1","size_bytes":9007199254740992}"#;
    assert!(matches!(
        ArtifactDescriptor::from_strict_json(unsafe_int),
        Err(UsfContractError::UnsafeInteger { .. })
    ));

    // BOM UTF-8 proibido sob USF-CANON-1.
    assert!(matches!(
        parse_strict_json_value("\u{FEFF}{}"),
        Err(UsfContractError::Utf8BomForbidden)
    ));
}

#[test]
fn xct_id_principal_and_catalog_binding_rules() {
    assert_eq!(CANONICAL_LAB_IDS.len(), 25);
    assert!(is_canonical_lab_id("USF-CORE-001"));
    assert!(is_canonical_lab_id("USF-FND-003"));
    assert!(!is_canonical_lab_id("USF-CORE-999"));

    let p = PrincipalId::parse("usf://execution/COMPONENT/USF-CORE-001").expect("principal válido");
    assert_eq!(p.trust_domain(), "execution");
    assert_eq!(p.principal_type(), PrincipalType::Component);
    assert_eq!(p.principal_id(), "USF-CORE-001");
    assert!(p.validate_component_binding("USF-CORE-001", true).is_ok());

    // XCT-ID-001: componente inexistente no catálogo falha quando exigido.
    let p_unknown =
        PrincipalId::parse("usf://execution/COMPONENT/USF-CORE-999").expect("sintaxe válida");
    assert!(matches!(
        p_unknown.validate_component_binding("USF-CORE-999", true),
        Err(UsfContractError::InvalidComponentId(_))
    ));

    // Vínculo divergente falha fechado.
    assert!(matches!(
        p.validate_component_binding("USF-FND-001", true),
        Err(UsfContractError::PrincipalComponentMismatch { .. })
    ));

    // XCT-ID-003: principal COMPONENT sem component_id válido é rejeitado.
    assert!(matches!(
        PrincipalId::parse("usf://execution/COMPONENT/not-a-component"),
        Err(UsfContractError::InvalidPrincipalId(_))
    ));
}

#[test]
fn xct_state_lifecycle_observation_and_evidence_rules() {
    // Transições normativas do ciclo de vida (UCC §7.2).
    assert!(ComponentLifecycleState::Draft
        .transition_to(ComponentLifecycleState::Validated)
        .is_ok());
    assert!(ComponentLifecycleState::Revoked
        .transition_to(ComponentLifecycleState::Verified)
        .is_err());

    // Transições de observação (ADR-XCF-002).
    assert_eq!(
        ExecutionObservationState::Known
            .transition_to(ExecutionObservationState::Unknown)
            .unwrap()
            .transition_to(ExecutionObservationState::Reconciling)
            .unwrap()
            .transition_to(ExecutionObservationState::Unresolved)
            .unwrap(),
        ExecutionObservationState::Unresolved
    );
    assert!(ExecutionObservationState::Unknown
        .transition_to(ExecutionObservationState::Reconciled)
        .is_err());

    // XCT-STATE-002 / XCT-STATE-006: evidência PASS proibida em UNKNOWN, RECONCILING e UNRESOLVED.
    for obs in ["UNKNOWN", "RECONCILING", "UNRESOLVED"] {
        let raw = format!(
            r#"{{"evidence_id":"USF-EVIDENCE-001","execution_id":"USF-EXECUTION-001","observation_state":"{obs}","result":"PASS","schema_version":"1","subject":{{"artifact_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","artifact_id":"artifact-demo-001"}},"verifier_principal_id":"usf://verification/VERIFIER/verifier-001"}}"#
        );
        assert!(matches!(
            EvidenceRecord::from_strict_json(&raw),
            Err(UsfContractError::PositiveEvidenceForbidden { .. })
        ));
    }

    // XCI-08: executor não pode atuar como próprio verificador independente.
    let self_verified = r#"{
        "evidence_id": "USF-EVIDENCE-002",
        "evidence_type": "INDEPENDENT_VERIFICATION_EVIDENCE",
        "execution_id": "USF-EXECUTION-001",
        "executor_principal_id": "usf://verification/VERIFIER/verifier-001",
        "result": "PASS",
        "schema_version": "1",
        "subject": {
            "artifact_digest": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "artifact_id": "artifact-demo-001"
        },
        "verifier_principal_id": "usf://verification/VERIFIER/verifier-001"
    }"#;
    assert!(matches!(
        EvidenceRecord::from_strict_json(self_verified),
        Err(UsfContractError::SelfVerificationForbidden { .. })
    ));

    // ADR-XCF-005: estados incertos proíbem retry automático.
    assert!(MutationOperationState::IntentDurable.allows_starting_effect());
    assert!(!MutationOperationState::Authorized.allows_starting_effect());
    assert!(MutationOperationState::EffectUnknown.forbids_automatic_retry());
    assert!(MutationOperationState::ReconciliationRequired.forbids_automatic_retry());
}

#[test]
fn xct_dep_canonical_dependency_graph_and_bootstrap_cycle_rules() {
    let catalog: BTreeSet<&str> = CANONICAL_LAB_IDS.iter().copied().collect();

    // XCT-DEP-001: componente de destino inexistente -> rejeitado.
    let unknown_target = vec![DependencyEdge {
        source_component_id: "USF-TOOL-002".to_string(),
        target_component_id: "USF-NOPE-999".to_string(),
        dependency_type: DependencyType::BuildDependency,
        version_constraint: "^1.0.0".to_string(),
        required_capabilities: vec![],
        failure_behavior: DependencyFailureBehavior::FailClosed,
        bootstrap_exception_reference: None,
        optional: false,
    }];
    assert!(matches!(
        validate_dependency_graph(&unknown_target, &catalog),
        Err(UsfContractError::UnknownDependencyComponent { .. })
    ));

    // XCT-DEP-002: dependência sem versão -> rejeitada.
    let missing_version = vec![DependencyEdge {
        source_component_id: "USF-TOOL-002".to_string(),
        target_component_id: "USF-TOOL-001".to_string(),
        dependency_type: DependencyType::BuildDependency,
        version_constraint: "   ".to_string(),
        required_capabilities: vec![],
        failure_behavior: DependencyFailureBehavior::FailClosed,
        bootstrap_exception_reference: None,
        optional: false,
    }];
    assert!(matches!(
        validate_dependency_graph(&missing_version, &catalog),
        Err(UsfContractError::MissingDependencyVersion { .. })
    ));

    // XCT-DEP-004 / NEG-017-A: ciclo de build sem perfil de bootstrap -> rejeitado.
    let cycle_without_bootstrap = vec![
        DependencyEdge {
            source_component_id: "USF-TOOL-001".to_string(),
            target_component_id: "USF-TOOL-002".to_string(),
            dependency_type: DependencyType::BuildDependency,
            version_constraint: "^1.0.0".to_string(),
            required_capabilities: vec![],
            failure_behavior: DependencyFailureBehavior::FailClosed,
            bootstrap_exception_reference: None,
            optional: false,
        },
        DependencyEdge {
            source_component_id: "USF-TOOL-002".to_string(),
            target_component_id: "USF-TOOL-001".to_string(),
            dependency_type: DependencyType::BuildDependency,
            version_constraint: "^1.0.0".to_string(),
            required_capabilities: vec![],
            failure_behavior: DependencyFailureBehavior::FailClosed,
            bootstrap_exception_reference: None,
            optional: false,
        },
    ];
    assert!(matches!(
        validate_dependency_graph(&cycle_without_bootstrap, &catalog),
        Err(UsfContractError::BuildDependencyCycle { .. })
    ));

    // XCT-DEP-007 / POS-BOOT-001: ciclo de build com perfil de bootstrap explícito -> aprovado.
    let mut cycle_with_bootstrap = cycle_without_bootstrap;
    cycle_with_bootstrap[1].bootstrap_exception_reference =
        Some("USF-BOOTSTRAP-PROFILE-v0.1#compiler-stage0".to_string());
    assert!(validate_dependency_graph(&cycle_with_bootstrap, &catalog).is_ok());
}

#[test]
fn policy_decision_rejects_unsorted_or_duplicate_capabilities() {
    let unsorted = r#"{"capabilities":["artifact.verify","artifact.read"],"decision":"ALLOW","policy_id":"USF-POLICY-001","principal_id":"usf://execution/COMPONENT/USF-CORE-001","resource_scope":{"artifact_id":"artifact-demo-001","project_id":"demo"},"schema_version":"1"}"#;
    assert!(matches!(
        PolicyDecision::from_strict_json(unsorted),
        Err(UsfContractError::InvalidCapabilities(_))
    ));

    let duplicate = r#"{"capabilities":["artifact.read","artifact.read"],"decision":"ALLOW","policy_id":"USF-POLICY-001","principal_id":"usf://execution/COMPONENT/USF-CORE-001","resource_scope":{"artifact_id":"artifact-demo-001","project_id":"demo"},"schema_version":"1"}"#;
    assert!(matches!(
        PolicyDecision::from_strict_json(duplicate),
        Err(UsfContractError::InvalidCapabilities(_))
    ));

    // DENY permite capabilities vazias.
    let deny_empty = r#"{"capabilities":[],"decision":"DENY","policy_id":"USF-POLICY-002","principal_id":"usf://execution/COMPONENT/USF-CORE-001","resource_scope":{"artifact_id":"artifact-demo-001","project_id":"demo"},"schema_version":"1"}"#;
    let parsed = PolicyDecision::from_strict_json(deny_empty).expect("DENY com lista vazia");
    assert_eq!(parsed.capabilities.len(), 0);
}

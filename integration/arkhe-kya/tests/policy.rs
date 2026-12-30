mod status_support;
mod support;
use arkhe_kya_experimental::{policy::*, status::StatusPurpose};
fn run(policy: VerifierPolicy, revoked: bool, status_present: bool) -> serde_json::Value {
    let (p, c) = support::fixture();
    let mut bytes = vec![0; 16384];
    if revoked {
        bytes[0] = 0x80;
    }
    let status = serde_json::to_string(&status_support::status(
        &p,
        0,
        &bytes,
        StatusPurpose::Revocation,
    ))
    .unwrap();
    verify_under_policy(
        &serde_json::to_string(&p).unwrap(),
        &serde_json::to_string(&c).unwrap(),
        if status_present { Some(&status) } else { None },
        &serde_json::to_string(&policy).unwrap(),
    )
}
#[test]
fn policy_requires_tee_rejects_not_attested() {
    let r = run(
        VerifierPolicy {
            require_tee: true,
            ..VerifierPolicy::default()
        },
        false,
        true,
    );
    assert_eq!(r["decision"], "REJECT");
    assert!(r["reasons"]
        .as_array()
        .unwrap()
        .contains(&"runtime_not_attested".into()));
}
#[test]
fn policy_allows_not_attested_only_with_limitations() {
    let r = run(VerifierPolicy::default(), false, true);
    assert_eq!(r["decision"], "ACCEPT_WITH_LIMITATIONS");
    assert_eq!(r["authorization_granted"], false);
    assert_eq!(r["checks"]["principal_legal_identity"], "NOT_VERIFIED");
}
#[test]
fn optional_status_does_not_hide_revoked_evidence_and_default_requires_it() {
    assert_eq!(
        run(VerifierPolicy::default(), false, false)["decision"],
        "REJECT"
    );
    let p = VerifierPolicy {
        require_revocation_check: false,
        ..VerifierPolicy::default()
    };
    assert_eq!(
        run(p.clone(), false, false)["decision"],
        "ACCEPT_WITH_LIMITATIONS"
    );
    assert_eq!(run(p, true, true)["decision"], "REJECT");
}
#[test]
fn policy_freshness_and_unsupported_requirements_fail_closed() {
    assert_eq!(
        run(
            VerifierPolicy {
                minimum_status_sequence: 8,
                ..VerifierPolicy::default()
            },
            false,
            true
        )["decision"],
        "REJECT"
    );
    assert_eq!(
        run(
            VerifierPolicy {
                max_status_age_seconds: 149,
                ..VerifierPolicy::default()
            },
            false,
            true
        )["decision"],
        "REJECT"
    );
    assert_eq!(
        run(
            VerifierPolicy {
                require_icp_brasil: true,
                ..VerifierPolicy::default()
            },
            false,
            true
        )["decision"],
        "REJECT"
    );
    assert_eq!(
        run(
            VerifierPolicy {
                require_anchor: true,
                ..VerifierPolicy::default()
            },
            false,
            true
        )["decision"],
        "REJECT"
    );
}
#[test]
fn self_declared_success_cannot_replace_cryptographic_evidence() {
    let (_, c) = support::fixture();
    let forged = r#"{"declaration":{"credential_revocation":"not_revoked","runtime_model":"attested","principal_legal_identity":"ativa"}}"#;
    let r = verify_under_policy(
        forged,
        &serde_json::to_string(&c).unwrap(),
        None,
        &serde_json::to_string(&VerifierPolicy::default()).unwrap(),
    );
    assert_eq!(r["decision"], "REJECT");
}

#[test]
fn policy_parser_enforces_f01_strict_json() {
    let (p, c) = support::fixture();
    let p_json = serde_json::to_string(&p).unwrap();
    let c_json = serde_json::to_string(&c).unwrap();
    let valid_policy = serde_json::to_string(&VerifierPolicy::default()).unwrap();
    for bad_policy in [
        format!("\u{FEFF}{valid_policy}"),
        valid_policy.replacen(
            "\"require_tee\":false",
            "\"require_tee\":false,\"require_tee\":false",
            1,
        ),
        format!("{valid_policy} {{}}"),
    ] {
        let report = verify_under_policy(&p_json, &c_json, None, &bad_policy);
        assert_eq!(report["decision"], "REJECT");
        assert!(report["reasons"]
            .as_array()
            .unwrap()
            .contains(&"POLICY_INVALID".into()));
    }
}

#[test]
fn policy_rejects_duplicate_json_keys_fail_closed() {
    let (p, c) = support::fixture();
    let policy_json = serde_json::to_string(&VerifierPolicy::default())
        .unwrap()
        .replacen(
            "\"require_tee\":false",
            "\"require_tee\":true,\"require_tee\":false",
            1,
        );
    let r = verify_under_policy(
        &serde_json::to_string(&p).unwrap(),
        &serde_json::to_string(&c).unwrap(),
        None,
        &policy_json,
    );
    assert_eq!(r["decision"], "REJECT");
    assert_eq!(r["authorization_granted"], false);
    assert_eq!(r["reasons"], serde_json::json!(["POLICY_INVALID"]));
}

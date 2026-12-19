//! Testes de contrato cross-language do Effect Ledger (`arkhe.effect-ledger.v1`).
//!
//! Falham deterministicamente se qualquer estado canônico, transição permitida,
//! validação fail-closed ou digest determinístico compartilhado com
//! `rafael-arkhe/quadratic-agi:packages/agi-core/src/agi_core/receipt_kernel.py`
//! for removido ou sofrer drift de schema.

use arkhe_runtime::effect_ledger::{
    canonical_schema_digest_sha256, canonical_schema_json, parse_effect_ledger_transition_json,
    parse_effect_state, validate_effect_transition, EffectLedgerError, EffectLedgerState,
    EffectLedgerTransitionRecord, CANONICAL_EFFECT_STATES, CANONICAL_EFFECT_TRANSITIONS,
    EFFECT_LEDGER_SCHEMA_VERSION,
};

const EXPECTED_CANONICAL_SCHEMA_JSON: &str = r#"{"schema_version":"arkhe.effect-ledger.v1","states":["Prepare","Execute","Commit","Compensate","RECONCILIATION_REQUIRED"],"transitions":[["Prepare","Execute"],["Prepare","Compensate"],["Execute","Commit"],["Execute","Compensate"],["Execute","RECONCILIATION_REQUIRED"],["RECONCILIATION_REQUIRED","Commit"],["RECONCILIATION_REQUIRED","Compensate"]]}"#;
const EXPECTED_CANONICAL_SCHEMA_DIGEST: &str =
    "baaa8a1fc54006fdceb0a952ceed682c53fee8c95aca203f51ba9d08aa54946f";

#[test]
fn canonical_effect_ledger_schema_digest_matches_cross_language_contract() {
    assert_eq!(EFFECT_LEDGER_SCHEMA_VERSION, "arkhe.effect-ledger.v1");
    assert_eq!(canonical_schema_json(), EXPECTED_CANONICAL_SCHEMA_JSON);
    assert_eq!(
        canonical_schema_digest_sha256(),
        EXPECTED_CANONICAL_SCHEMA_DIGEST
    );
}

#[test]
fn canonical_transition_matrix_enforces_exact_seven_edges_fail_closed() {
    let mut allowed_count = 0usize;
    let mut rejected_count = 0usize;

    for from in CANONICAL_EFFECT_STATES {
        for to in CANONICAL_EFFECT_STATES {
            let expected_allowed = CANONICAL_EFFECT_TRANSITIONS.contains(&(from, to));
            let res = validate_effect_transition(from, to);
            if expected_allowed {
                assert!(
                    res.is_ok(),
                    "transição canônica {from} -> {to} deveria ser aceita"
                );
                allowed_count += 1;
            } else {
                assert_eq!(
                    res,
                    Err(EffectLedgerError::InvalidTransition { from, to }),
                    "transição proibida {from} -> {to} deve falhar em modo fail-closed"
                );
                rejected_count += 1;
            }
        }
    }

    assert_eq!(allowed_count, 7);
    assert_eq!(rejected_count, 18);
    assert!(EffectLedgerState::Commit.is_terminal());
    assert!(EffectLedgerState::Compensate.is_terminal());
    assert!(!EffectLedgerState::Prepare.is_terminal());
    assert!(!EffectLedgerState::Execute.is_terminal());
    assert!(!EffectLedgerState::ReconciliationRequired.is_terminal());
}

#[test]
fn unknown_and_legacy_wire_states_rejected_fail_closed() {
    for invalid in [
        "",
        "prepare",
        "PREPARE",
        "EXECUTE",
        "COMMIT",
        "COMPENSATE",
        "reconciliation_required",
        "UNCERTAIN",
        "COMPLETED",
        "PENDING",
        "FAILED",
        " Prepare",
        "Prepare ",
    ] {
        assert_eq!(
            parse_effect_state(invalid),
            Err(EffectLedgerError::UnknownState(invalid.to_owned())),
            "estado wire divergente {invalid:?} deve ser rejeitado fail-closed"
        );
    }
}

#[test]
fn rust_python_boundary_json_serialization_and_digest_parity() {
    let op_id = "11".repeat(32);
    let receipt_digest = "aa".repeat(32);

    let vectors = [
        (
            EffectLedgerTransitionRecord::new(
                op_id.clone(),
                EffectLedgerState::Prepare,
                EffectLedgerState::Execute,
                1,
                None,
                None,
            )
            .expect("Prepare -> Execute válido"),
            r#"{"fence":1,"from_state":"Prepare","operation_id":"1111111111111111111111111111111111111111111111111111111111111111","reason":null,"receipt_digest":null,"schema_version":"arkhe.effect-ledger.v1","to_state":"Execute"}"#,
            "ea4c1ad50fc49a909cd550de9f6bc8eb54e33ec11b6ac232a85d4d83370c72c4",
        ),
        (
            EffectLedgerTransitionRecord::new(
                op_id.clone(),
                EffectLedgerState::Execute,
                EffectLedgerState::Commit,
                2,
                Some(receipt_digest.clone()),
                None,
            )
            .expect("Execute -> Commit válido"),
            r#"{"fence":2,"from_state":"Execute","operation_id":"1111111111111111111111111111111111111111111111111111111111111111","reason":null,"receipt_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","schema_version":"arkhe.effect-ledger.v1","to_state":"Commit"}"#,
            "e89857535944eb802cb840eb0c9ce2b8e325d5626b9649f9fd5a1510f3cc53da",
        ),
        (
            EffectLedgerTransitionRecord::new(
                op_id.clone(),
                EffectLedgerState::Execute,
                EffectLedgerState::ReconciliationRequired,
                2,
                None,
                Some("upstream probe indeterminate".into()),
            )
            .expect("Execute -> RECONCILIATION_REQUIRED válido"),
            r#"{"fence":2,"from_state":"Execute","operation_id":"1111111111111111111111111111111111111111111111111111111111111111","reason":"upstream probe indeterminate","receipt_digest":null,"schema_version":"arkhe.effect-ledger.v1","to_state":"RECONCILIATION_REQUIRED"}"#,
            "3dbfcd2a9f91ecd4b539f896027e2d3933ed800755b5a68c50d620a7df4806d6",
        ),
        (
            EffectLedgerTransitionRecord::new(
                op_id.clone(),
                EffectLedgerState::ReconciliationRequired,
                EffectLedgerState::Compensate,
                3,
                None,
                Some("operator rollback".into()),
            )
            .expect("RECONCILIATION_REQUIRED -> Compensate válido"),
            r#"{"fence":3,"from_state":"RECONCILIATION_REQUIRED","operation_id":"1111111111111111111111111111111111111111111111111111111111111111","reason":"operator rollback","receipt_digest":null,"schema_version":"arkhe.effect-ledger.v1","to_state":"Compensate"}"#,
            "3ed49dbf4be2f5d977f6026bc17fe6140b2797d4970d01218747b2934dc2aa4b",
        ),
    ];

    for (record, expected_json, expected_digest) in vectors {
        let serialized = record.to_canonical_json().expect("serialização canônica");
        assert_eq!(serialized, expected_json);
        assert_eq!(
            record.canonical_digest_sha256().expect("digest sha256"),
            expected_digest
        );
        let roundtrip =
            parse_effect_ledger_transition_json(&serialized).expect("roundtrip canônico");
        assert_eq!(roundtrip, record);
    }

    // Rejeição fail-closed de campos desconhecidos, schema divergente, transição ilegal e invariantes.
    let invalid_payloads = [
        // Campo extra desconhecido
        r#"{"extra":true,"fence":1,"from_state":"Prepare","operation_id":"1111111111111111111111111111111111111111111111111111111111111111","reason":null,"receipt_digest":null,"schema_version":"arkhe.effect-ledger.v1","to_state":"Execute"}"#,
        // Estado desconhecido na fronteira
        r#"{"fence":1,"from_state":"UNCERTAIN","operation_id":"1111111111111111111111111111111111111111111111111111111111111111","reason":null,"receipt_digest":null,"schema_version":"arkhe.effect-ledger.v1","to_state":"Commit"}"#,
        // Transição proibida Prepare -> Commit
        r#"{"fence":1,"from_state":"Prepare","operation_id":"1111111111111111111111111111111111111111111111111111111111111111","reason":null,"receipt_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","schema_version":"arkhe.effect-ledger.v1","to_state":"Commit"}"#,
        // Drift de schema_version
        r#"{"fence":1,"from_state":"Prepare","operation_id":"1111111111111111111111111111111111111111111111111111111111111111","reason":null,"receipt_digest":null,"schema_version":"arkhe.effect-ledger.v2","to_state":"Execute"}"#,
        // Commit sem receipt_digest
        r#"{"fence":2,"from_state":"Execute","operation_id":"1111111111111111111111111111111111111111111111111111111111111111","reason":null,"receipt_digest":null,"schema_version":"arkhe.effect-ledger.v1","to_state":"Commit"}"#,
        // RECONCILIATION_REQUIRED sem reason
        r#"{"fence":2,"from_state":"Execute","operation_id":"1111111111111111111111111111111111111111111111111111111111111111","reason":null,"receipt_digest":null,"schema_version":"arkhe.effect-ledger.v1","to_state":"RECONCILIATION_REQUIRED"}"#,
        // fence == 0
        r#"{"fence":0,"from_state":"Prepare","operation_id":"1111111111111111111111111111111111111111111111111111111111111111","reason":null,"receipt_digest":null,"schema_version":"arkhe.effect-ledger.v1","to_state":"Execute"}"#,
    ];
    for payload in invalid_payloads {
        assert!(
            parse_effect_ledger_transition_json(payload).is_err(),
            "payload inválido deveria ser rejeitado fail-closed: {payload}"
        );
    }
}

#[test]
fn persisted_slot_status_mapping_rejects_divergent_or_corrupt_states() {
    assert_eq!(
        EffectLedgerState::from_persisted_slot_status("UNCERTAIN", false),
        Ok(EffectLedgerState::Execute)
    );
    assert_eq!(
        EffectLedgerState::from_persisted_slot_status("COMPLETED", true),
        Ok(EffectLedgerState::Commit)
    );
    assert_eq!(
        EffectLedgerState::from_persisted_slot_status("RECONCILIATION_REQUIRED", false),
        Ok(EffectLedgerState::ReconciliationRequired)
    );

    // Combinações inconsistentes ou desconhecidas devem falhar em modo fail-closed.
    for (status, has_receipt) in [
        ("COMPLETED", false),
        ("UNCERTAIN", true),
        ("RECONCILIATION_REQUIRED", true),
        ("PENDING", false),
        ("UNKNOWN", false),
    ] {
        assert!(
            EffectLedgerState::from_persisted_slot_status(status, has_receipt).is_err(),
            "slot persistido corrompido ({status}, has_receipt={has_receipt}) deve falhar fail-closed"
        );
    }
}

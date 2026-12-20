//! Testes de integração consumidor para vínculo obrigatório de
//! `WorkloadProvenanceManifest` nos artefatos RSI de `arkhe-agent`
//! (`verified_plan::plan_verified` e `eval_learning::RsiConvergenceCheckpoint`).

use arkhe_agent::eval_learning::{
    AtomicCheckpointStore, CheckpointCommitError, FilesystemCheckpointStore,
    RsiConvergenceCheckpoint,
};
use arkhe_agent::verified_plan::{
    plan_schema_digest, plan_verified, WorkloadProvenanceManifest, PLAN_CANDIDATE_KIND,
};
use arkhe_cognition_sdk::{
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    Digest32, HostAdmission, UntrustedModelCandidate,
};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(label: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "arkhe-workload-provenance-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("criar diretório temporário de teste");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sample_intent() -> WorkIntent {
    WorkIntent {
        requested_by: "rsi-audit-consumer".into(),
        intent_type: WorkIntentType::Publish,
        target: Digest32([0x11; 32]),
        parameters_digest: Digest32([0x22; 32]),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity(Digest32([0x33; 32])),
        claimed_created_at: 1_760_000_000,
    }
}

fn admit_plan_bytes(raw: &[u8]) -> (Digest32, arkhe_cognition_sdk::EvidenceReader) {
    let mut host = HostAdmission::default();
    let candidate = UntrustedModelCandidate {
        model_id: "qwen3-pinned".into(),
        model_revision: "rev-2026".into(),
        kind: PLAN_CANDIDATE_KIND.into(),
        grammar_schema_digest: plan_schema_digest(),
        payload_bytes: raw.to_vec(),
        causal_parents: vec![],
        policy_digest: None,
    };
    host.admit_model_candidate(&candidate, b"", b"")
        .expect("admissão do candidato no HostAdmission")
}

fn plan_payload_with_provenance(provenance: Option<Value>) -> Vec<u8> {
    let mut obj = json!({
        "intent_summary": "promover checkpoint RSI auditável",
        "steps": [
            {
                "step_id": "s1",
                "action": "verify_checkpoint",
                "protected": false,
                "preconditions": ["artifact_staged"],
                "effects": ["artifact_verified"]
            },
            {
                "step_id": "s2",
                "action": "promote_checkpoint",
                "protected": true,
                "preconditions": ["artifact_verified"],
                "effects": ["checkpoint_promoted"]
            }
        ],
        "rollback_action": "restore_previous_checkpoint",
        "confidence_bps": 9100
    });
    if let Some(prov) = provenance {
        obj["workload_provenance"] = prov;
    }
    serde_json::to_vec(&obj).expect("serializar candidato de plano")
}

#[test]
fn rejects_rsi_artifact_missing_or_mismatched_workload_provenance() {
    let intent = sample_intent();
    let initial_facts = vec!["artifact_staged".to_owned()];

    // 1. Plano RSI sem `workload_provenance` deve falhar fail-closed.
    let missing_manifest_raw = plan_payload_with_provenance(None);
    let (missing_ref, missing_reader) = admit_plan_bytes(&missing_manifest_raw);
    assert!(
        plan_verified(
            &intent,
            missing_ref,
            &missing_manifest_raw,
            &initial_facts,
            &missing_reader,
        )
        .is_err(),
        "plano sem workload_provenance deve ser rejeitado fail-closed"
    );

    // 2. Plano RSI sem `workload_id` (vazio) deve falhar fail-closed.
    let mut no_workload_id = WorkloadProvenanceManifest::current_default();
    no_workload_id.workload_id.clear();
    let no_workload_raw = plan_payload_with_provenance(Some(json!(no_workload_id)));
    let (no_workload_ref, no_workload_reader) = admit_plan_bytes(&no_workload_raw);
    assert!(
        plan_verified(
            &intent,
            no_workload_ref,
            &no_workload_raw,
            &initial_facts,
            &no_workload_reader,
        )
        .is_err(),
        "plano com workload_id vazio deve ser rejeitado fail-closed"
    );

    // 3. Plano RSI com `trusted_base_digest` divergente (adulterado) deve falhar fail-closed.
    let mut tampered_digest = WorkloadProvenanceManifest::current_default();
    tampered_digest.trusted_base_digest = "ff".repeat(32);
    let tampered_raw = plan_payload_with_provenance(Some(json!(tampered_digest)));
    let (tampered_ref, tampered_reader) = admit_plan_bytes(&tampered_raw);
    let err = plan_verified(
        &intent,
        tampered_ref,
        &tampered_raw,
        &initial_facts,
        &tampered_reader,
    )
    .unwrap_err();
    assert_eq!(
        err, "workload provenance trusted_base_digest mismatch",
        "trusted_base_digest divergente deve ser rejeitado explicitamente"
    );

    // 4. Plano RSI com `git_commit` ou `build_flags_digest` adulterados mantendo o digest antigo falha fail-closed.
    let mut tampered_commit = WorkloadProvenanceManifest::current_default();
    tampered_commit.git_commit = "cafebabe1234567890".into();
    let tampered_commit_raw = plan_payload_with_provenance(Some(json!(tampered_commit)));
    let (tc_ref, tc_reader) = admit_plan_bytes(&tampered_commit_raw);
    assert_eq!(
        plan_verified(
            &intent,
            tc_ref,
            &tampered_commit_raw,
            &initial_facts,
            &tc_reader
        )
        .unwrap_err(),
        "workload provenance trusted_base_digest mismatch"
    );

    // 5. Campos extras desconhecidos em `workload_provenance` devem ser rejeitados (`deny_unknown_fields`).
    let mut extra_field_val = serde_json::to_value(WorkloadProvenanceManifest::current_default())
        .expect("serializar manifesto");
    extra_field_val["freeform_note"] = json!("nota solta não tipada");
    let extra_raw = plan_payload_with_provenance(Some(extra_field_val));
    let (extra_ref, extra_reader) = admit_plan_bytes(&extra_raw);
    assert!(
        plan_verified(
            &intent,
            extra_ref,
            &extra_raw,
            &initial_facts,
            &extra_reader
        )
        .is_err(),
        "campo desconhecido em workload_provenance deve ser rejeitado fail-closed"
    );

    // 6. Checkpoint RSI sem `workload_id` ou com `trusted_base_digest` divergente deve falhar fail-closed.
    let err_no_id = RsiConvergenceCheckpoint::new_with_provenance(
        "rsi-epoch-001",
        1,
        42,
        3,
        2,
        9_400,
        18_500,
        None,
        no_workload_id,
    )
    .unwrap_err();
    assert!(matches!(
        err_no_id,
        CheckpointCommitError::InvalidCheckpoint(_)
    ));

    let err_bad_digest = RsiConvergenceCheckpoint::new_with_provenance(
        "rsi-epoch-001",
        1,
        42,
        3,
        2,
        9_400,
        18_500,
        None,
        tampered_digest,
    )
    .unwrap_err();
    assert!(matches!(
        err_bad_digest,
        CheckpointCommitError::InvalidCheckpoint(_)
    ));

    // 7. Checkpoint RSI em disco sem `workload_provenance` ou com manifesto adulterado é rejeitado na leitura.
    let tmp = TempTestDir::new("reject-disk-tamper");
    let target_path = tmp.path().join("rsi_convergence.checkpoint.json");
    let store = FilesystemCheckpointStore::new();

    let valid_ckpt =
        RsiConvergenceCheckpoint::new("rsi-epoch-001", 1, 42, 3, 2, 9_400, 18_500, None)
            .expect("checkpoint válido");
    let mut raw_ckpt_val = serde_json::to_value(&valid_ckpt).expect("serializar checkpoint");
    raw_ckpt_val
        .as_object_mut()
        .expect("objeto JSON")
        .remove("workload_provenance");
    fs::write(
        &target_path,
        serde_json::to_vec(&raw_ckpt_val).expect("bytes JSON sem proveniência"),
    )
    .expect("gravar fixture sem proveniência");
    assert!(
        matches!(
            store.load_verified(&target_path),
            Err(CheckpointCommitError::CorruptedActiveCheckpoint(_))
        ),
        "checkpoint em disco sem workload_provenance deve falhar fail-closed"
    );
}

#[test]
fn verifies_rsi_plan_and_checkpoint_with_complete_workload_provenance() {
    let manifest = WorkloadProvenanceManifest::current_default();
    let expected_digest = manifest
        .verify()
        .expect("manifesto de proveniência atual deve verificar");
    assert!(!manifest.workload_id.is_empty());
    assert!(!manifest.git_commit.is_empty());
    assert!(!manifest.rustc_version.is_empty());
    assert_eq!(manifest.build_flags_digest.len(), 64);
    assert_eq!(manifest.trusted_base_digest, expected_digest.to_hex());

    // Fluxo de plano verificado com manifesto completo.
    let raw = plan_payload_with_provenance(Some(json!(manifest)));
    let (cand_ref, reader) = admit_plan_bytes(&raw);
    let (plan, wer) = plan_verified(
        &sample_intent(),
        cand_ref,
        &raw,
        &["artifact_staged".into()],
        &reader,
    )
    .expect("plano com WorkloadProvenanceManifest válido deve ser aceito");

    assert_eq!(plan.workload_provenance, manifest);
    assert_eq!(
        plan.workload_provenance
            .verify_against(&manifest)
            .expect("manifesto no Plan deve bater com a base confiável"),
        expected_digest
    );
    let wer_manifest: WorkloadProvenanceManifest = serde_json::from_str(
        wer.uncertainty_note
            .as_deref()
            .expect("WorkerExecutionRecord deve carregar o manifesto serializado"),
    )
    .expect("manifesto tipado no WorkerExecutionRecord");
    assert_eq!(wer_manifest, manifest);

    // Fluxo de checkpoint RSI persistido atomicamente com manifesto verificável.
    let tmp = TempTestDir::new("valid-checkpoint");
    let target_path = tmp.path().join("rsi_convergence.checkpoint.json");
    let store = FilesystemCheckpointStore::new();
    let ckpt = RsiConvergenceCheckpoint::new("rsi-epoch-001", 1, 77, 4, 1, 9_600, 12_000, None)
        .expect("construir checkpoint válido");
    assert_eq!(ckpt.workload_provenance, manifest);
    let receipt = store
        .commit_atomic(&target_path, &ckpt)
        .expect("promover checkpoint com proveniência válida");
    assert_eq!(receipt.promoted_digest, ckpt.payload_digest);

    let loaded = store
        .load_verified(&target_path)
        .expect("recarregar checkpoint")
        .expect("checkpoint presente");
    assert_eq!(loaded.workload_provenance, manifest);
    assert_eq!(
        loaded
            .workload_provenance
            .verify()
            .expect("manifesto recarregado deve permanecer válido"),
        expected_digest
    );
}

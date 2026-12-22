//! Testes de integração consumidor para staging atômico, promoção e rollback
//! verificável de checkpoints de convergência RSI em `eval_learning`.

use arkhe_agent::eval_learning::{
    predict, AtomicCheckpointStore, CheckpointCommitError, FilesystemCheckpointStore,
    HarnessAttributionLabel, HarnessAttributionSummary, HarnessEditScope, HarnessSelectionOutcome,
    HarnessSelectionVerdict, RsiConvergenceCheckpoint,
};
use arkhe_cognition_sdk::Digest32;
use serde_json::json;
use std::fs;
use std::io::{self, Write};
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
            "arkhe-eval-learning-atomic-{label}-{}-{seq}",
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

fn list_stage_files(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .expect("ler diretório temporário")
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.contains(".stage.") && name.ends_with(".tmp"))
        })
        .collect()
}

#[test]
fn preserves_previous_checkpoint_on_interrupted_write_and_rolls_back() {
    let tmp = TempTestDir::new("interrupted-write");
    let target_path = tmp.path().join("rsi_convergence.checkpoint.json");
    let store = FilesystemCheckpointStore::new();

    // 1. Fluxo consumidor real: inferência afim + gravação atômica do checkpoint v1.
    let task_v1 = json!({ "examples": [[1, 5], [3, 11], [5, 17]], "query": 10 });
    assert_eq!(predict(&task_v1), Some(32));

    let ckpt_v1 = RsiConvergenceCheckpoint::new("rsi-epoch-001", 1, 42, 3, 2, 9_400, 18_500, None)
        .expect("construir checkpoint v1");
    let receipt_v1 = store
        .commit_atomic(&target_path, &ckpt_v1)
        .expect("promover checkpoint v1");
    assert_eq!(receipt_v1.previous_digest, None);
    assert_eq!(receipt_v1.promoted_digest, ckpt_v1.payload_digest);
    assert_eq!(receipt_v1.epoch, 1);

    let raw_v1_before = fs::read(&target_path).expect("ler bytes brutos de v1");
    assert!(
        list_stage_files(tmp.path()).is_empty(),
        "não deve restar arquivo de staging após promoção bem-sucedida"
    );

    // 2. Simula falha de I/O / escrita interrompida no meio da gravação de v2.
    // Sem staging atômico, uma gravação direta sobrescreveria e truncaria `target_path`.
    let ckpt_v2 = RsiConvergenceCheckpoint::new(
        "rsi-epoch-002",
        2,
        43,
        4,
        1,
        9_750,
        12_000,
        Some(ckpt_v1.payload_digest),
    )
    .expect("construir checkpoint v2");

    let interrupted = store.commit_atomic_with_writer(&target_path, &ckpt_v2, |file, bytes| {
        let half = (bytes.len() / 2).max(1);
        file.write_all(&bytes[..half])?;
        file.flush()?;
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "escrita interrompida simulada por falha de I/O",
        ))
    });

    match interrupted {
        Err(CheckpointCommitError::StagingFailed {
            stage_path,
            reason,
            rollback,
        }) => {
            assert!(
                reason.contains("escrita interrompida simulada"),
                "motivo da falha deve ser preservado no erro: {reason}"
            );
            assert!(
                rollback.stage_cleaned,
                "rollback deve limpar o arquivo temporário de staging"
            );
            assert!(
                !stage_path.exists(),
                "arquivo de staging parcial não pode permanecer em disco"
            );
            assert_eq!(
                rollback.preserved_digest,
                Some(ckpt_v1.payload_digest),
                "rollback deve confirmar digest BLAKE3 do checkpoint v1 intacto"
            );
            assert_ne!(
                rollback.receipt_digest,
                Digest32::ZERO,
                "recibo de rollback deve carregar digest BLAKE3 não-nulo"
            );
        }
        other => panic!("esperava StagingFailed com rollback verificável, obteve {other:?}"),
    }

    // 3. Verifica integridade bit-a-bit e criptográfica do checkpoint v1 após a falha.
    let raw_v1_after = fs::read(&target_path).expect("ler bytes brutos após rollback");
    assert_eq!(
        raw_v1_after, raw_v1_before,
        "checkpoint anterior não pode ser sobrescrito ou corrompido em escrita interrompida"
    );
    let reloaded = store
        .load_verified(&target_path)
        .expect("recarregar checkpoint v1 íntegro")
        .expect("checkpoint v1 deve continuar presente");
    assert_eq!(reloaded, ckpt_v1);
    assert!(
        list_stage_files(tmp.path()).is_empty(),
        "não deve restar arquivo de staging órfão após rollback"
    );

    // 4. Após recuperação, uma nova tentativa limpa promove v2 atomicamente.
    let receipt_v2 = store
        .commit_atomic(&target_path, &ckpt_v2)
        .expect("promover checkpoint v2 após recuperação");
    assert_eq!(receipt_v2.previous_digest, Some(ckpt_v1.payload_digest));
    assert_eq!(receipt_v2.promoted_digest, ckpt_v2.payload_digest);
    assert_eq!(receipt_v2.epoch, 2);

    let active_v2 = store
        .load_verified(&target_path)
        .expect("recarregar checkpoint v2")
        .expect("checkpoint v2 deve estar ativo");
    assert_eq!(active_v2, ckpt_v2);
}

#[test]
fn rejects_truncated_or_corrupted_stage_before_promotion_and_rolls_back() {
    let tmp = TempTestDir::new("corrupted-stage");
    let target_path = tmp.path().join("rsi_convergence.checkpoint.json");
    let store = FilesystemCheckpointStore::new();

    let ckpt_v1 = RsiConvergenceCheckpoint::new("rsi-epoch-001", 1, 10, 2, 7, 9_100, 22_000, None)
        .expect("construir v1");
    let _ = store
        .commit_atomic(&target_path, &ckpt_v1)
        .expect("promover v1");

    let ckpt_v2 = RsiConvergenceCheckpoint::new(
        "rsi-epoch-002",
        2,
        11,
        2,
        8,
        9_500,
        15_000,
        Some(ckpt_v1.payload_digest),
    )
    .expect("construir v2");

    // Simula escrita silenciosamente truncada que retorna Ok(()).
    let truncated_res = store.commit_atomic_with_writer(&target_path, &ckpt_v2, |file, bytes| {
        file.write_all(&bytes[..bytes.len() / 3])?;
        file.sync_all()
    });

    match truncated_res {
        Err(CheckpointCommitError::StagingFailed { rollback, .. }) => {
            assert!(rollback.stage_cleaned);
            assert_eq!(rollback.preserved_digest, Some(ckpt_v1.payload_digest));
        }
        other => panic!("esperava rejeição fail-closed de staging truncado, obteve {other:?}"),
    }

    assert_eq!(
        store
            .load_verified(&target_path)
            .expect("recarregar v1")
            .expect("v1 preservado"),
        ckpt_v1
    );
    assert!(list_stage_files(tmp.path()).is_empty());
}

#[test]
fn rolls_back_and_preserves_state_on_promotion_failure() {
    let tmp = TempTestDir::new("promotion-fail");
    // Alvo aponta para um diretório existente para forçar falha determinística de `fs::rename`.
    let blocking_dir = tmp.path().join("blocked_target_dir");
    fs::create_dir_all(&blocking_dir).expect("criar diretório bloqueante");

    let store = FilesystemCheckpointStore::new();
    let ckpt_v1 = RsiConvergenceCheckpoint::new("rsi-epoch-001", 1, 7, 1, 0, 8_800, 30_000, None)
        .expect("construir v1");
    let staged = store
        .stage_checkpoint(&blocking_dir, &ckpt_v1)
        .expect("staging deve concluir antes da promoção");
    let stage_path = staged.stage_path.clone();

    let promoted = store.promote_staged(staged, None);
    match promoted {
        Err(CheckpointCommitError::PromotionFailed { rollback, .. }) => {
            assert!(
                rollback.stage_cleaned,
                "rollback após falha de promoção deve remover o arquivo em staging"
            );
            assert!(!stage_path.exists());
            assert_eq!(rollback.preserved_digest, None);
        }
        other => panic!("esperava PromotionFailed com rollback verificável, obteve {other:?}"),
    }

    assert!(list_stage_files(tmp.path()).is_empty());
}

#[test]
fn rejects_stale_epoch_and_parent_digest_mismatch_fail_closed() {
    let tmp = TempTestDir::new("monotonic-lineage");
    let target_path = tmp.path().join("rsi_convergence.checkpoint.json");
    let store = FilesystemCheckpointStore::new();

    let ckpt_v1 = RsiConvergenceCheckpoint::new("rsi-epoch-001", 1, 99, 5, -3, 9_200, 20_000, None)
        .expect("construir v1");
    let _ = store
        .commit_atomic(&target_path, &ckpt_v1)
        .expect("promover v1");

    // Época duplicada ou regressiva deve falhar antes de qualquer staging.
    let stale = RsiConvergenceCheckpoint::new(
        "rsi-epoch-001-dup",
        1,
        100,
        5,
        -2,
        9_300,
        19_000,
        Some(ckpt_v1.payload_digest),
    )
    .expect("construir candidato com época duplicada");
    assert_eq!(
        store.commit_atomic(&target_path, &stale).unwrap_err(),
        CheckpointCommitError::StaleEpoch {
            active_epoch: 1,
            candidate_epoch: 1,
        }
    );

    // parent_digest divergente deve falhar fail-closed.
    let wrong_parent = RsiConvergenceCheckpoint::new(
        "rsi-epoch-002-bad-parent",
        2,
        101,
        5,
        -1,
        9_500,
        14_000,
        Some(Digest32([0xAA; 32])),
    )
    .expect("construir candidato com parent_digest incorreto");
    assert_eq!(
        store
            .commit_atomic(&target_path, &wrong_parent)
            .unwrap_err(),
        CheckpointCommitError::ParentDigestMismatch {
            expected: Some(ckpt_v1.payload_digest),
            actual: Some(Digest32([0xAA; 32])),
        }
    );

    assert_eq!(
        store
            .load_verified(&target_path)
            .expect("recarregar v1")
            .expect("v1 intacto"),
        ckpt_v1
    );
    assert!(list_stage_files(tmp.path()).is_empty());
}

#[test]
fn rejects_corrupted_active_checkpoint_fail_closed() {
    let tmp = TempTestDir::new("corrupted-active");
    let target_path = tmp.path().join("rsi_convergence.checkpoint.json");
    let store = FilesystemCheckpointStore::new();

    fs::write(&target_path, br#"{"schema_version":"truncated"#).expect("gravar fixture corrompida");

    assert!(matches!(
        store.load_verified(&target_path),
        Err(CheckpointCommitError::CorruptedActiveCheckpoint(_))
    ));

    let candidate = RsiConvergenceCheckpoint::new("rsi-epoch-002", 2, 1, 1, 1, 9_000, 10_000, None)
        .expect("construir candidato");
    assert!(matches!(
        store.commit_atomic(&target_path, &candidate),
        Err(CheckpointCommitError::CorruptedActiveCheckpoint(_))
    ));
}

#[test]
fn eval_learning_forbids_direct_non_atomic_checkpoint_writes() {
    // Guardrail estrutural: impede reintrodução de gravações diretas `fs::write`
    // sobre checkpoints em `eval_learning.rs`.
    let src = include_str!("../src/eval_learning.rs");
    assert!(
        !src.contains("fs::write"),
        "eval_learning.rs não deve usar fs::write direto; use staging atômico + rename"
    );
    assert!(
        src.contains("sync_all"),
        "eval_learning.rs deve sincronizar o arquivo de staging com sync_all antes da promoção"
    );
    assert!(
        src.contains("fs::rename"),
        "eval_learning.rs deve promover checkpoints atomicamente via fs::rename"
    );
}

#[test]
fn checkpoint_promotion_rejects_confounded_or_unattributed_harness_edit() {
    let tmp = TempTestDir::new("harness-attribution");
    let target_path = tmp.path().join("rsi_convergence.checkpoint.json");
    let store = FilesystemCheckpointStore::new();

    // 1. Baseline v1 promovido normalmente.
    let ckpt_v1 = RsiConvergenceCheckpoint::new("rsi-epoch-001", 1, 42, 3, 2, 9_400, 18_500, None)
        .expect("construir checkpoint v1");
    let _ = store
        .commit_atomic(&target_path, &ckpt_v1)
        .expect("promover checkpoint v1");

    // 2. Checkpoint sem atribuição de harness (`None`) deve ser rejeitado em `promote()`.
    let unattributed = RsiConvergenceCheckpoint::new_with_harness_attribution(
        "rsi-epoch-002-unattributed",
        2,
        43,
        4,
        1,
        9_500,
        15_000,
        Some(ckpt_v1.payload_digest),
        None,
    )
    .expect("construir candidato sem atribuição");
    let staged_unattributed = store
        .stage_checkpoint(&target_path, &unattributed)
        .expect("staging do candidato sem atribuição");
    assert!(
        matches!(
            store.promote(staged_unattributed, Some(ckpt_v1.payload_digest)),
            Err(CheckpointCommitError::InvalidHarnessAttribution(_))
        ),
        "promote() deve bloquear checkpoint sem HarnessAttributionSummary"
    );
    assert!(list_stage_files(tmp.path()).is_empty());

    // 3. Mutação de harness classificada como CONFOUNDED deve falhar em `promote()` e `commit_atomic()`.
    let confounded_attr = HarnessAttributionSummary::new(
        HarnessEditScope::Inv,
        HarnessAttributionLabel::Confounded,
        Digest32([0x55; 32]),
        "ext-replicator-01",
    );
    let confounded = RsiConvergenceCheckpoint::new_with_harness_attribution(
        "rsi-epoch-002-confounded",
        2,
        44,
        4,
        1,
        9_600,
        14_000,
        Some(ckpt_v1.payload_digest),
        Some(confounded_attr),
    )
    .expect("construir candidato CONFOUNDED");
    let staged_confounded = store
        .stage_checkpoint(&target_path, &confounded)
        .expect("staging do candidato CONFOUNDED");
    assert!(
        matches!(
            store.promote(staged_confounded, Some(ckpt_v1.payload_digest)),
            Err(CheckpointCommitError::InvalidHarnessAttribution(_))
        ),
        "promote() deve bloquear mutação CONFOUNDED"
    );
    assert!(
        matches!(
            store.commit_atomic(&target_path, &confounded),
            Err(CheckpointCommitError::InvalidHarnessAttribution(_))
        ),
        "commit_atomic() também deve bloquear mutação CONFOUNDED"
    );

    // 4. Contraste pareado ausente (`Digest32::ZERO`) ou replicador vazio devem ser bloqueados.
    let zero_contrast = RsiConvergenceCheckpoint::new_with_harness_attribution(
        "rsi-epoch-002-no-contrast",
        2,
        45,
        4,
        1,
        9_650,
        13_000,
        Some(ckpt_v1.payload_digest),
        Some(HarnessAttributionSummary::new(
            HarnessEditScope::Dom,
            HarnessAttributionLabel::Helped,
            Digest32::ZERO,
            "ext-replicator-01",
        )),
    )
    .expect("construir candidato sem contraste pareado");
    assert!(
        matches!(
            store.commit_atomic(&target_path, &zero_contrast),
            Err(CheckpointCommitError::InvalidHarnessAttribution(_))
        ),
        "paired_contrast_digest nulo deve bloquear promoção"
    );

    let empty_replicator = RsiConvergenceCheckpoint::new_with_harness_attribution(
        "rsi-epoch-002-no-replicator",
        2,
        46,
        4,
        1,
        9_650,
        13_000,
        Some(ckpt_v1.payload_digest),
        Some(HarnessAttributionSummary::new(
            HarnessEditScope::Dom,
            HarnessAttributionLabel::Helped,
            Digest32([0x77; 32]),
            "   ",
        )),
    )
    .expect("construir candidato sem replicador independente");
    assert!(
        matches!(
            store.commit_atomic(&target_path, &empty_replicator),
            Err(CheckpointCommitError::InvalidHarnessAttribution(_))
        ),
        "independent_replicator_id vazio deve bloquear promoção"
    );

    // Checkpoint v1 permanece íntegro após todas as rejeições.
    assert_eq!(
        store
            .load_verified(&target_path)
            .expect("recarregar v1")
            .expect("v1 intacto"),
        ckpt_v1
    );
    assert!(list_stage_files(tmp.path()).is_empty());

    // 5. Atribuição tipada válida (`DOM` + `Helped` + contraste pareado + replicador independente) promove.
    let valid_attr = HarnessAttributionSummary::new(
        HarnessEditScope::Dom,
        HarnessAttributionLabel::Helped,
        Digest32([0x77; 32]),
        "ext-replicator-01",
    );
    let ckpt_v2 = RsiConvergenceCheckpoint::new_with_harness_attribution(
        "rsi-epoch-002-attributed",
        2,
        47,
        4,
        1,
        9_700,
        12_500,
        Some(ckpt_v1.payload_digest),
        Some(valid_attr.clone()),
    )
    .expect("construir candidato com atribuição válida");
    let staged_v2 = store
        .stage_checkpoint(&target_path, &ckpt_v2)
        .expect("staging de v2 válido");
    let receipt_v2 = store
        .promote(staged_v2, Some(ckpt_v1.payload_digest))
        .expect("promover v2 com HarnessAttributionSummary válido");
    assert_eq!(receipt_v2.promoted_digest, ckpt_v2.payload_digest);
    assert_eq!(receipt_v2.previous_digest, Some(ckpt_v1.payload_digest));

    let reloaded = store
        .load_verified(&target_path)
        .expect("recarregar v2")
        .expect("v2 ativo");
    assert_eq!(reloaded.harness_attribution, Some(valid_attr));
}

#[test]
fn checkpoint_promotion_rejects_harness_selection_regression_below_baseline() {
    let tmp = TempTestDir::new("harness-selection-regression");
    let target_path = tmp.path().join("rsi_convergence.checkpoint.json");
    let store = FilesystemCheckpointStore::new();

    // 1. Promove baseline v1 (convergence_score_bps = 9_400, brier_score_ppm = 18_500).
    let baseline_v1 =
        RsiConvergenceCheckpoint::new("rsi-baseline-001", 1, 42, 3, 2, 9_400, 18_500, None)
            .expect("construir baseline v1");
    let _ = store
        .commit_atomic(&target_path, &baseline_v1)
        .expect("promover baseline v1");

    let valid_attr = HarnessAttributionSummary::new(
        HarnessEditScope::Dom,
        HarnessAttributionLabel::Helped,
        Digest32([0x88; 32]),
        "ext-replicator-02",
    );

    // 2. Candidato com atribuição válida mas regressão em convergence_score_bps (9_200 < 9_400)
    // deve ser rejeitado em modo fail-closed tanto em `promote()` quanto em `commit_atomic()`.
    let regressed_convergence = RsiConvergenceCheckpoint::new_with_harness_attribution(
        "rsi-cand-regressed-conv",
        2,
        43,
        3,
        2,
        9_200,
        15_000,
        Some(baseline_v1.payload_digest),
        Some(valid_attr.clone()),
    )
    .expect("construir candidato com regressão de convergência");

    let staged_conv = store
        .stage_checkpoint(&target_path, &regressed_convergence)
        .expect("staging do candidato com regressão de convergência");
    match store.promote(staged_conv, Some(baseline_v1.payload_digest)) {
        Err(CheckpointCommitError::HarnessSelectionRegression {
            baseline_convergence_score_bps,
            candidate_convergence_score_bps,
            verdict,
            ..
        }) => {
            assert_eq!(baseline_convergence_score_bps, 9_400);
            assert_eq!(candidate_convergence_score_bps, 9_200);
            assert_eq!(verdict.outcome, HarnessSelectionOutcome::RejectRegression);
            assert!(!verdict.is_promoted());
            assert_eq!(verdict.convergence_delta_bps, -200);
        }
        other => panic!(
            "esperava HarnessSelectionRegression em promote() para queda de convergence_score_bps, obteve {other:?}"
        ),
    }
    assert!(list_stage_files(tmp.path()).is_empty());

    assert!(
        matches!(
            store.commit_atomic(&target_path, &regressed_convergence),
            Err(CheckpointCommitError::HarnessSelectionRegression { .. })
        ),
        "commit_atomic() também deve rejeitar regressão de convergence_score_bps abaixo da baseline"
    );

    // 3. Candidato com convergence_score_bps maior mas regressão em brier_score_ppm (21_000 > 18_500)
    // deve ser rejeitado em modo fail-closed.
    let regressed_brier = RsiConvergenceCheckpoint::new_with_harness_attribution(
        "rsi-cand-regressed-brier",
        2,
        44,
        3,
        2,
        9_600,
        21_000,
        Some(baseline_v1.payload_digest),
        Some(valid_attr.clone()),
    )
    .expect("construir candidato com regressão de Brier");

    let staged_brier = store
        .stage_checkpoint(&target_path, &regressed_brier)
        .expect("staging do candidato com regressão de Brier");
    match store.promote(staged_brier, Some(baseline_v1.payload_digest)) {
        Err(CheckpointCommitError::HarnessSelectionRegression {
            baseline_brier_score_ppm,
            candidate_brier_score_ppm,
            verdict,
            ..
        }) => {
            assert_eq!(baseline_brier_score_ppm, 18_500);
            assert_eq!(candidate_brier_score_ppm, 21_000);
            assert_eq!(verdict.outcome, HarnessSelectionOutcome::RejectRegression);
            assert_eq!(verdict.brier_delta_ppm, 2_500);
        }
        other => panic!(
            "esperava HarnessSelectionRegression em promote() para alta de brier_score_ppm, obteve {other:?}"
        ),
    }
    assert!(list_stage_files(tmp.path()).is_empty());

    assert!(
        matches!(
            store.commit_atomic(&target_path, &regressed_brier),
            Err(CheckpointCommitError::HarnessSelectionRegression { .. })
        ),
        "commit_atomic() também deve rejeitar regressão de brier_score_ppm acima da baseline"
    );

    // Baseline v1 permanece intacta em disco após todas as rejeições.
    assert_eq!(
        store
            .load_verified(&target_path)
            .expect("recarregar baseline v1")
            .expect("baseline v1 intacta"),
        baseline_v1
    );

    // 4. Candidato sem regressão (convergence >= 9_400 e brier <= 18_500) passa no veredito e promove.
    let non_regressing = RsiConvergenceCheckpoint::new_with_harness_attribution(
        "rsi-cand-improved",
        2,
        45,
        4,
        1,
        9_650,
        14_000,
        Some(baseline_v1.payload_digest),
        Some(valid_attr),
    )
    .expect("construir candidato melhorado");
    let verdict = HarnessSelectionVerdict::evaluate(&baseline_v1, &non_regressing);
    assert!(verdict.is_promoted());
    assert_eq!(verdict.outcome, HarnessSelectionOutcome::Promote);

    let staged_ok = store
        .stage_checkpoint(&target_path, &non_regressing)
        .expect("staging de candidato válido");
    let receipt = store
        .promote(staged_ok, Some(baseline_v1.payload_digest))
        .expect("promover candidato sem regressão");
    assert_eq!(receipt.promoted_digest, non_regressing.payload_digest);
    assert_eq!(receipt.previous_digest, Some(baseline_v1.payload_digest));
}

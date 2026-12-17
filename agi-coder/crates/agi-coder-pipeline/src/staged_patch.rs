//! Isolated staged patch verification emitting signed WER, journal admission, and WormGraph anchor.
use agi_coder_core::ed25519_dalek::SigningKey;
use agi_coder_core::{
    serde_json, ContentHash, Evidence, SelfCheckResult, TestResults, Timestamp, WorkIntent,
    WorkerExecutionRecord,
};
use agi_coder_journal::{AdmissionResult, DurableOperationJournal, Status};
use agi_coder_kernel::{ContainmentGate, FileEvidenceStore, Policy};
use agi_coder_verification::{ProcessOutcome, TestCommand};
use agi_coder_wormgraph::DurableWormGraph;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagedPatchSpec {
    pub relative_path: String,
    pub new_contents: String,
}

#[derive(Debug, Clone)]
pub struct StagedPatchRequest<'a> {
    pub source_workspace: &'a Path,
    pub patches: &'a [StagedPatchSpec],
    pub intent: &'a WorkIntent,
    pub policy: &'a Policy,
    pub command: &'a TestCommand,
    pub worker_id: &'a str,
    pub signing_key: &'a SigningKey,
    pub now: Timestamp,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagedPatchOutcome {
    pub operation_id: ContentHash,
    pub output_digest: ContentHash,
    pub wer_digest: ContentHash,
    pub wormgraph_leaf_index: u64,
    pub wormgraph_root: ContentHash,
}

#[derive(Debug, thiserror::Error)]
pub enum StagedPatchError {
    #[error("unsafe patch path '{0}': must be a clean relative path without '..' or root prefix")]
    UnsafePath(String),
    #[error("staging i/o error: {0}")]
    Io(String),
    #[error("staged command failed ({0:?})")]
    CommandFailed(ProcessOutcome),
    #[error("journal error: {0}")]
    Journal(#[from] agi_coder_journal::JournalError),
    #[error("evidence store error: {0}")]
    Evidence(#[from] agi_coder_kernel::FileEvidenceError),
    #[error("gate denied: {0}")]
    Gate(#[from] agi_coder_kernel::GateError),
    #[error("wormgraph error: {0}")]
    WormGraph(#[from] agi_coder_wormgraph::DurableWormGraphError),
    #[error("core error: {0}")]
    Core(#[from] agi_coder_core::Error),
}

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn validate_relative_path(raw: &str) -> Result<PathBuf, StagedPatchError> {
    if raw.trim().is_empty() || raw.contains('\\') || raw.contains(':') {
        return Err(StagedPatchError::UnsafePath(raw.to_string()));
    }
    let path = Path::new(raw);
    let mut clean = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            _ => return Err(StagedPatchError::UnsafePath(raw.to_string())),
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(StagedPatchError::UnsafePath(raw.to_string()));
    }
    Ok(clean)
}

fn copy_workspace_filtered(src: &Path, dst: &Path) -> Result<(), StagedPatchError> {
    fs::create_dir_all(dst).map_err(|e| StagedPatchError::Io(e.to_string()))?;
    for entry in fs::read_dir(src).map_err(|e| StagedPatchError::Io(e.to_string()))? {
        let entry = entry.map_err(|e| StagedPatchError::Io(e.to_string()))?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(name_str.as_ref(), "target" | ".git" | "node_modules") {
            continue;
        }
        let from = entry.path();
        let to = dst.join(&name);
        if from.is_dir() {
            copy_workspace_filtered(&from, &to)?;
        } else if from.is_file() {
            fs::copy(&from, &to).map_err(|e| StagedPatchError::Io(e.to_string()))?;
        }
    }
    Ok(())
}

fn hash_staged_tree(root: &Path) -> Result<ContentHash, StagedPatchError> {
    fn walk(
        base: &Path,
        cur: &Path,
        out: &mut BTreeMap<String, Vec<u8>>,
    ) -> Result<(), StagedPatchError> {
        for entry in fs::read_dir(cur).map_err(|e| StagedPatchError::Io(e.to_string()))? {
            let entry = entry.map_err(|e| StagedPatchError::Io(e.to_string()))?;
            let path = entry.path();
            if path.is_dir() {
                walk(base, &path, out)?;
            } else if path.is_file() {
                let rel = path
                    .strip_prefix(base)
                    .map_err(|e| StagedPatchError::Io(e.to_string()))?
                    .to_string_lossy()
                    .replace('\\', "/");
                let bytes = fs::read(&path).map_err(|e| StagedPatchError::Io(e.to_string()))?;
                out.insert(rel, bytes);
            }
        }
        Ok(())
    }
    let mut files = BTreeMap::new();
    walk(root, root, &mut files)?;
    let mut parts: Vec<Vec<u8>> = Vec::with_capacity(files.len() * 2);
    for (rel, data) in files {
        parts.push(rel.into_bytes());
        parts.push(ContentHash::hash(&data).as_bytes().to_vec());
    }
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    Ok(ContentHash::domain("AGI/STAGED_TREE/v1", &refs))
}

fn run_trusted_in_dir(cmd: &TestCommand, dir: &Path, timeout_ms: u64) -> ProcessOutcome {
    let mut child = match Command::new(&cmd.program)
        .args(&cmd.args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return ProcessOutcome::Error(e.to_string()),
    };
    let timeout = Duration::from_millis(timeout_ms.max(50));
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return if status.success() {
                    ProcessOutcome::Passed
                } else {
                    ProcessOutcome::Failed
                };
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return ProcessOutcome::Error(e.to_string());
            }
            Ok(None) => {}
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return ProcessOutcome::TimedOut;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Apply patches inside an isolated temporary staging copy, verify command execution,
/// sign a WER, admit into durable journal, authorize through ContainmentGate, and anchor in WormGraph.
pub fn verify_staged_patch_and_emit_wer(
    req: &StagedPatchRequest<'_>,
    policy_template: &Policy,
    journal: &mut DurableOperationJournal,
    evidence_store: &mut FileEvidenceStore,
    wormgraph: &mut DurableWormGraph,
) -> Result<StagedPatchOutcome, StagedPatchError> {
    let mut validated_patches = Vec::with_capacity(req.patches.len());
    for patch in req.patches {
        let rel = validate_relative_path(&patch.relative_path)?;
        validated_patches.push((rel, patch.new_contents.as_str()));
    }

    let op_id = match journal.admit(req.intent)? {
        AdmissionResult::New(id) => id,
        AdmissionResult::Replay(bytes) => {
            let prev: StagedPatchOutcome =
                serde_json::from_slice(&bytes).map_err(|e| StagedPatchError::Io(e.to_string()))?;
            return Ok(prev);
        }
        other => {
            return Err(StagedPatchError::Io(format!(
                "unexpected journal admission state: {other:?}"
            )));
        }
    };

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let stage_root = std::env::temp_dir().join(format!("agi-coder-stage-{nanos}"));
    let _guard = TempDirGuard(stage_root.clone());
    copy_workspace_filtered(req.source_workspace, &stage_root)?;

    for (rel, contents) in validated_patches {
        let target = stage_root.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| StagedPatchError::Io(e.to_string()))?;
        }
        fs::write(&target, contents.as_bytes()).map_err(|e| StagedPatchError::Io(e.to_string()))?;
    }

    let outcome = run_trusted_in_dir(req.command, &stage_root, req.timeout_ms);
    if outcome != ProcessOutcome::Passed {
        let _ = journal.finish(
            op_id,
            Status::Failed,
            None,
            Some(format!("staged test outcome: {outcome:?}")),
        );
        return Err(StagedPatchError::CommandFailed(outcome));
    }

    let output_digest = hash_staged_tree(&stage_root)?;
    let plan_bytes: Vec<u8> = req
        .patches
        .iter()
        .flat_map(|p| p.relative_path.as_bytes())
        .copied()
        .collect();
    let plan_digest = ContentHash::domain("AGI/STAGED_PLAN/v1", &[&plan_bytes]);

    let wer = WorkerExecutionRecord {
        operation_id: op_id,
        intent_digest: req.intent.digest()?,
        prev_hash: None,
        worker: req.worker_id.to_string(),
        plan_digest,
        output: output_digest,
        tests: TestResults {
            passed: 1,
            failed: 0,
            skipped: 0,
        },
        test_artifact: output_digest,
        self_check: SelfCheckResult::Pass,
        completed_at: req.now,
        signer: String::new(),
        record_hash: ContentHash::hash(b""),
        signature: Vec::new(),
    }
    .sign(req.signing_key)?;

    let wer_digest = evidence_store.insert(Evidence::WorkerExecution(wer))?;
    let mut effective_policy = policy_template.clone();
    effective_policy.expected_output = output_digest;

    let auth = ContainmentGate::authorize(
        req.intent,
        wer_digest,
        evidence_store,
        &effective_policy,
        req.now,
    )?;
    let leaf_index = wormgraph.append(auth.evidence())?;
    let wormgraph_root = wormgraph.root();

    let result = StagedPatchOutcome {
        operation_id: auth.operation(),
        output_digest,
        wer_digest,
        wormgraph_leaf_index: leaf_index,
        wormgraph_root,
    };
    let encoded = serde_json::to_vec(&result).map_err(|e| StagedPatchError::Io(e.to_string()))?;
    journal.finish(op_id, Status::Completed, Some(encoded), None)?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agi_coder_core::hex;
    use agi_coder_core::{Did, EvidenceStore, RequestIdentity, WorkIntentType};

    fn test_cmd(dir: &Path) -> TestCommand {
        if cfg!(windows) {
            TestCommand {
                program: "cmd".into(),
                args: vec!["/C".into(), "exit".into(), "0".into()],
                working_directory: dir.to_path_buf(),
            }
        } else {
            TestCommand {
                program: "true".into(),
                args: vec![],
                working_directory: dir.to_path_buf(),
            }
        }
    }

    fn fail_cmd(dir: &Path) -> TestCommand {
        if cfg!(windows) {
            TestCommand {
                program: "cmd".into(),
                args: vec!["/C".into(), "exit".into(), "1".into()],
                working_directory: dir.to_path_buf(),
            }
        } else {
            TestCommand {
                program: "false".into(),
                args: vec![],
                working_directory: dir.to_path_buf(),
            }
        }
    }

    #[test]
    fn staged_patch_rejects_traversal_and_persists_valid_patch_without_mutating_source() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("agi-coder-stage-test-{nanos}"));
        let src_ws = root.join("src_ws");
        let state_dir = root.join("state");
        fs::create_dir_all(&src_ws).unwrap();
        fs::write(src_ws.join("hello.txt"), "before\n").unwrap();

        let signing_key = SigningKey::from_bytes(&[11u8; 32]);
        let signer_hex = hex::encode(signing_key.verifying_key().as_bytes());
        let intent = WorkIntent {
            requested_by: Did("did:example:ops".into()),
            intent_type: WorkIntentType::Implement,
            target: ContentHash::hash(b"ws"),
            parameters: serde_json::json!({ "patch": 1 }),
            request_identity: RequestIdentity(ContentHash::hash(b"stage-req-1")),
            created_at: Timestamp(1_700_000_000),
        };
        let policy = Policy {
            allowed_requesters: vec!["did:example:ops".into()],
            allowed_signers: vec![signer_hex],
            allowed_operations: vec![WorkIntentType::Implement],
            expected_output: ContentHash::hash(b"placeholder"),
            max_age_seconds: 600,
        };

        let mut journal = DurableOperationJournal::open(state_dir.join("journal")).unwrap();
        let mut store = FileEvidenceStore::open(state_dir.join("evidence")).unwrap();
        let mut wg = DurableWormGraph::open(state_dir.join("wormgraph")).unwrap();

        // 1. Traversal rejected before touching journal or disk
        let bad_req = StagedPatchRequest {
            source_workspace: &src_ws,
            patches: &[StagedPatchSpec {
                relative_path: "../escape.txt".into(),
                new_contents: "pwned".into(),
            }],
            intent: &intent,
            policy: &policy,
            command: &test_cmd(&src_ws),
            worker_id: "worker-stage",
            signing_key: &signing_key,
            now: Timestamp(1_700_000_010),
            timeout_ms: 5000,
        };
        assert!(matches!(
            verify_staged_patch_and_emit_wer(&bad_req, &policy, &mut journal, &mut store, &mut wg),
            Err(StagedPatchError::UnsafePath(_))
        ));

        // 2. Passing staged patch keeps live workspace untouched, emits WER, and anchors in WormGraph
        let ok_req = StagedPatchRequest {
            source_workspace: &src_ws,
            patches: &[StagedPatchSpec {
                relative_path: "hello.txt".into(),
                new_contents: "after\n".into(),
            }],
            intent: &intent,
            policy: &policy,
            command: &test_cmd(&src_ws),
            worker_id: "worker-stage",
            signing_key: &signing_key,
            now: Timestamp(1_700_000_010),
            timeout_ms: 5000,
        };
        let out =
            verify_staged_patch_and_emit_wer(&ok_req, &policy, &mut journal, &mut store, &mut wg)
                .unwrap();
        assert_eq!(out.wormgraph_leaf_index, 0);
        assert_eq!(
            fs::read_to_string(src_ws.join("hello.txt")).unwrap(),
            "before\n"
        );

        // Reopen durable stores and verify persistence
        let store_re = FileEvidenceStore::open(state_dir.join("evidence")).unwrap();
        assert!(store_re.get(&out.wer_digest).is_some());
        let wg_re = DurableWormGraph::open(state_dir.join("wormgraph")).unwrap();
        assert_eq!(wg_re.root(), out.wormgraph_root);

        // 3. Failing command fails closed and never anchors in WormGraph
        let fail_intent = WorkIntent {
            request_identity: RequestIdentity(ContentHash::hash(b"stage-req-fail")),
            ..intent.clone()
        };
        let fail_req = StagedPatchRequest {
            source_workspace: &src_ws,
            patches: &[StagedPatchSpec {
                relative_path: "hello.txt".into(),
                new_contents: "broken\n".into(),
            }],
            intent: &fail_intent,
            policy: &policy,
            command: &fail_cmd(&src_ws),
            worker_id: "worker-stage",
            signing_key: &signing_key,
            now: Timestamp(1_700_000_020),
            timeout_ms: 5000,
        };
        assert!(matches!(
            verify_staged_patch_and_emit_wer(&fail_req, &policy, &mut journal, &mut store, &mut wg),
            Err(StagedPatchError::CommandFailed(ProcessOutcome::Failed))
        ));
        assert_eq!(wg.len(), 1);

        let _ = fs::remove_dir_all(root);
    }
}

use agi_coder_core::{serde_json, ContentHash, Evidence, EvidenceStore};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Default)]
pub struct InMemoryEvidenceStore(BTreeMap<ContentHash, Evidence>);
impl InMemoryEvidenceStore {
    pub fn insert(&mut self, evidence: Evidence) -> Result<ContentHash, agi_coder_core::Error> {
        match &evidence {
            Evidence::WorkerExecution(r) => r.verify()?,
        }
        let digest = evidence.digest();
        self.0.insert(digest, evidence);
        Ok(digest)
    }
}
impl EvidenceStore for InMemoryEvidenceStore {
    fn get(&self, h: &ContentHash) -> Option<&Evidence> {
        self.0.get(h)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum FileEvidenceError {
    #[error("evidence i/o error: {0}")]
    Io(String),
    #[error("corrupt evidence artifact on disk: {0}")]
    Corrupt(String),
    #[error(transparent)]
    Core(#[from] agi_coder_core::Error),
}

/// Content-addressed disk-backed EvidenceStore persisting verified `.wer.json` bundles.
pub struct FileEvidenceStore {
    dir: PathBuf,
    entries: BTreeMap<ContentHash, Evidence>,
}

impl FileEvidenceStore {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, FileEvidenceError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir).map_err(|e| FileEvidenceError::Io(e.to_string()))?;
        let mut entries = BTreeMap::new();

        for item in fs::read_dir(&dir).map_err(|e| FileEvidenceError::Io(e.to_string()))? {
            let entry = item.map_err(|e| FileEvidenceError::Io(e.to_string()))?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.ends_with(".wer.json") {
                continue;
            }
            let expected_hex = name.trim_end_matches(".wer.json");
            let bytes = fs::read(&path).map_err(|e| FileEvidenceError::Io(e.to_string()))?;
            let ev: Evidence = serde_json::from_slice(&bytes)
                .map_err(|e| FileEvidenceError::Corrupt(format!("{name}: {e}")))?;
            match &ev {
                Evidence::WorkerExecution(r) => r.verify()?,
            }
            let digest = ev.digest();
            if digest.to_string() != expected_hex {
                return Err(FileEvidenceError::Corrupt(format!(
                    "{name} digest mismatch (computed {digest})"
                )));
            }
            entries.insert(digest, ev);
        }

        Ok(Self { dir, entries })
    }

    pub fn insert(&mut self, evidence: Evidence) -> Result<ContentHash, FileEvidenceError> {
        match &evidence {
            Evidence::WorkerExecution(r) => r.verify()?,
        }
        let digest = evidence.digest();
        let file_name = format!("{digest}.wer.json");
        let target_path = self.dir.join(file_name);
        if !target_path.exists() {
            let encoded = serde_json::to_vec_pretty(&evidence)
                .map_err(|e| FileEvidenceError::Io(e.to_string()))?;
            let tmp_path = self.dir.join(format!(".tmp.{digest}.wer.json"));
            {
                let mut f =
                    File::create(&tmp_path).map_err(|e| FileEvidenceError::Io(e.to_string()))?;
                f.write_all(&encoded)
                    .map_err(|e| FileEvidenceError::Io(e.to_string()))?;
                f.flush()
                    .map_err(|e| FileEvidenceError::Io(e.to_string()))?;
                f.sync_all()
                    .map_err(|e| FileEvidenceError::Io(e.to_string()))?;
            }
            fs::rename(&tmp_path, &target_path)
                .map_err(|e| FileEvidenceError::Io(e.to_string()))?;
        }
        self.entries.insert(digest, evidence);
        Ok(digest)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl EvidenceStore for FileEvidenceStore {
    fn get(&self, h: &ContentHash) -> Option<&Evidence> {
        self.entries.get(h)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agi_coder_core::ed25519_dalek::SigningKey;
    use agi_coder_core::{
        Did, RequestIdentity, SelfCheckResult, TestResults, Timestamp, WorkIntent, WorkIntentType,
        WorkerExecutionRecord,
    };
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("agi-coder-ev-{name}-{nanos}"))
    }

    fn signed_evidence() -> Evidence {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let intent = WorkIntent {
            requested_by: Did("did:example:ops".into()),
            intent_type: WorkIntentType::Verify,
            target: ContentHash::hash(b"repo"),
            parameters: serde_json::json!({}),
            request_identity: RequestIdentity(ContentHash::hash(b"req")),
            created_at: Timestamp(100),
        };
        let wer = WorkerExecutionRecord {
            operation_id: intent.operation_id().unwrap(),
            intent_digest: intent.digest().unwrap(),
            prev_hash: None,
            worker: "worker-1".into(),
            plan_digest: ContentHash::hash(b"plan"),
            output: ContentHash::hash(b"out"),
            tests: TestResults {
                passed: 1,
                failed: 0,
                skipped: 0,
            },
            test_artifact: ContentHash::hash(b"log"),
            self_check: SelfCheckResult::Pass,
            completed_at: Timestamp(105),
            signer: String::new(),
            record_hash: ContentHash::hash(b""),
            signature: Vec::new(),
        }
        .sign(&key)
        .unwrap();
        Evidence::WorkerExecution(wer)
    }

    #[test]
    fn file_evidence_store_persists_and_detects_disk_tampering() {
        let dir = temp_dir("persist");
        let ev = signed_evidence();
        let digest = {
            let mut store = FileEvidenceStore::open(&dir).unwrap();
            store.insert(ev).unwrap()
        };

        let reopened = FileEvidenceStore::open(&dir).unwrap();
        assert_eq!(reopened.len(), 1);
        assert!(reopened.get(&digest).is_some());

        // Tamper stored file
        let file = dir.join(format!("{digest}.wer.json"));
        let tampered = fs::read_to_string(&file)
            .unwrap()
            .replace("\"worker-1\"", "\"tampered\"");
        fs::write(&file, tampered).unwrap();

        assert!(FileEvidenceStore::open(&dir).is_err());
        let _ = fs::remove_dir_all(dir);
    }
}

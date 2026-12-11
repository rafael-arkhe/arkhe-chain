//! Atomic file-based fenced checkpoint store (`Kind::Atomic`).
//!
//! Persists each operation's latest [`FencedCheckpoint`] by writing to a
//! sibling temporary file, calling `sync_all()`, and atomically renaming over
//! the target path. Monotonic fencing tokens reject stale writers.

use crate::{FencedCheckpoint, StateError};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Step(pub u64);

/// Durable atomic-rename checkpoint store rooted at a directory.
#[derive(Debug, Clone)]
pub struct AtomicStore {
    dir: PathBuf,
}

impl AtomicStore {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, StateError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    fn checkpoint_path(&self, operation_id: &str) -> Result<PathBuf, StateError> {
        if operation_id.is_empty()
            || !operation_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(StateError::InvalidOperationId(operation_id.into()));
        }
        Ok(self.dir.join(format!("{operation_id}.checkpoint.json")))
    }

    /// Persist a fenced checkpoint atomically. Rejects stale fences or
    /// regressive step numbers for the same fence.
    pub fn save(&self, checkpoint: &FencedCheckpoint) -> Result<(), StateError> {
        checkpoint.verify_checksum()?;
        let target = self.checkpoint_path(&checkpoint.operation_id)?;

        if target.exists() {
            let existing = self.load_path(&target)?;
            if checkpoint.fence < existing.fence
                || (checkpoint.fence == existing.fence && checkpoint.step < existing.step)
            {
                return Err(StateError::StaleFence {
                    operation_id: checkpoint.operation_id.clone(),
                    existing_fence: existing.fence,
                    attempted_fence: checkpoint.fence,
                });
            }
        }

        let tmp_name = format!(
            ".{}.fence-{}.step-{}.pid-{}.tmp",
            checkpoint.operation_id,
            checkpoint.fence,
            checkpoint.step.0,
            std::process::id()
        );
        let tmp_path = self.dir.join(tmp_name);
        let bytes = serde_json::to_vec_pretty(checkpoint)?;
        {
            let mut file = File::create(&tmp_path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
        }
        fs::rename(&tmp_path, &target)?;
        // Best-effort directory fsync on Unix to make the rename durable.
        if let Ok(dir_file) = File::open(&self.dir) {
            let _ = dir_file.sync_all();
        }
        Ok(())
    }

    fn load_path(&self, path: &Path) -> Result<FencedCheckpoint, StateError> {
        let bytes = fs::read(path)?;
        let cp: FencedCheckpoint = serde_json::from_slice(&bytes)
            .map_err(|e| StateError::Corrupted(format!("{}: {e}", path.display())))?;
        cp.verify_checksum()?;
        Ok(cp)
    }

    pub fn load(&self, operation_id: &str) -> Result<Option<FencedCheckpoint>, StateError> {
        let path = self.checkpoint_path(operation_id)?;
        if !path.exists() {
            return Ok(None);
        }
        Ok(Some(self.load_path(&path)?))
    }

    /// Recover all committed checkpoints in the directory, ignoring any
    /// incomplete `.tmp` files left behind by a crashed process.
    pub fn load_all(&self) -> Result<Vec<FencedCheckpoint>, StateError> {
        let mut recovered = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.ends_with(".tmp") {
                // Orphan temporary file from a mid-write crash; safe to ignore/clean up.
                let _ = fs::remove_file(&path);
                continue;
            }
            if name.ends_with(".checkpoint.json") {
                recovered.push(self.load_path(&path)?);
            }
        }
        recovered.sort_by(|a, b| a.operation_id.cmp(&b.operation_id));
        Ok(recovered)
    }
}

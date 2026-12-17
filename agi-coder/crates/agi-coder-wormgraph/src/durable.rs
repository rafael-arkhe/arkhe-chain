//! Crash-safe append-only WAL persistence for WormGraph MMR leaves and roots.
use crate::{InclusionProof, WormGraph};
use agi_coder_core::ContentHash;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub enum DurableWormGraphError {
    Corrupt(String),
    Io(String),
}

impl fmt::Display for DurableWormGraphError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Corrupt(msg) => write!(f, "corrupt wormgraph log: {msg}"),
            Self::Io(msg) => write!(f, "wormgraph i/o error: {msg}"),
        }
    }
}

impl std::error::Error for DurableWormGraphError {}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WormGraphWalEntry {
    index: u64,
    leaf: ContentHash,
    root_after: ContentHash,
    checksum: ContentHash,
}

fn entry_checksum(index: u64, leaf: ContentHash, root_after: ContentHash) -> ContentHash {
    ContentHash::domain(
        "AGI/WORMGRAPH/WAL/v1",
        &[&index.to_be_bytes(), leaf.as_bytes(), root_after.as_bytes()],
    )
}

pub struct DurableWormGraph {
    path: PathBuf,
    inner: WormGraph,
}

impl DurableWormGraph {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, DurableWormGraphError> {
        let dir = dir.as_ref();
        fs::create_dir_all(dir).map_err(|e| DurableWormGraphError::Io(e.to_string()))?;
        let path = dir.join("wormgraph.wal.jsonl");
        let mut inner = WormGraph::default();
        if path.exists() {
            let file = File::open(&path).map_err(|e| DurableWormGraphError::Io(e.to_string()))?;
            let reader = BufReader::new(file);
            for (line_no, raw) in reader.lines().enumerate() {
                let line = raw.map_err(|e| DurableWormGraphError::Io(e.to_string()))?;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let rec: WormGraphWalEntry = serde_json::from_str(trimmed).map_err(|e| {
                    DurableWormGraphError::Corrupt(format!("line {}: {e}", line_no + 1))
                })?;
                let expected_idx = inner.len() as u64;
                if rec.index != expected_idx {
                    return Err(DurableWormGraphError::Corrupt(format!(
                        "index mismatch: expected {}, got {}",
                        expected_idx, rec.index
                    )));
                }
                let expected_checksum = entry_checksum(rec.index, rec.leaf, rec.root_after);
                if rec.checksum != expected_checksum {
                    return Err(DurableWormGraphError::Corrupt(format!(
                        "checksum mismatch at index {}",
                        rec.index
                    )));
                }
                inner.append(rec.leaf);
                if inner.root() != rec.root_after {
                    return Err(DurableWormGraphError::Corrupt(format!(
                        "root mismatch after index {}",
                        rec.index
                    )));
                }
            }
        }
        Ok(Self { path, inner })
    }

    pub fn append(&mut self, leaf: ContentHash) -> Result<u64, DurableWormGraphError> {
        let mut trial_index = self.inner.len() as u64;
        self.inner.append(leaf);
        let root_after = self.inner.root();
        let checksum = entry_checksum(trial_index, leaf, root_after);
        let rec = WormGraphWalEntry {
            index: trial_index,
            leaf,
            root_after,
            checksum,
        };
        let encoded =
            serde_json::to_string(&rec).map_err(|e| DurableWormGraphError::Io(e.to_string()))?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| DurableWormGraphError::Io(e.to_string()))?;
        writeln!(file, "{encoded}").map_err(|e| DurableWormGraphError::Io(e.to_string()))?;
        file.flush()
            .map_err(|e| DurableWormGraphError::Io(e.to_string()))?;
        file.sync_all()
            .map_err(|e| DurableWormGraphError::Io(e.to_string()))?;
        trial_index = rec.index;
        Ok(trial_index)
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn root(&self) -> ContentHash {
        self.inner.root()
    }

    pub fn prove(&self, index: u64) -> Option<InclusionProof> {
        self.inner.prove(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify_inclusion;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("agi-coder-wg-{name}-{nanos}"))
    }

    #[test]
    fn durable_wormgraph_rebuilds_exact_root_and_proofs_across_reopen() {
        let dir = temp_dir("persist");
        let a = ContentHash::hash(b"leaf-a");
        let b = ContentHash::hash(b"leaf-b");
        let (root_expected, idx_b) = {
            let mut wg = DurableWormGraph::open(&dir).unwrap();
            assert_eq!(wg.append(a).unwrap(), 0);
            let idx = wg.append(b).unwrap();
            assert_eq!(idx, 1);
            (wg.root(), idx)
        };

        let reopened = DurableWormGraph::open(&dir).unwrap();
        assert_eq!(reopened.len(), 2);
        assert_eq!(reopened.root(), root_expected);
        let proof = reopened.prove(idx_b).unwrap();
        assert!(verify_inclusion(b, &proof, root_expected));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn durable_wormgraph_rejects_tampered_root() {
        let dir = temp_dir("tamper");
        {
            let mut wg = DurableWormGraph::open(&dir).unwrap();
            wg.append(ContentHash::hash(b"leaf-1")).unwrap();
        }
        let wal = dir.join("wormgraph.wal.jsonl");
        let content = fs::read_to_string(&wal)
            .unwrap()
            .replace("\"index\":0", "\"index\":1");
        fs::write(&wal, content).unwrap();
        assert!(matches!(
            DurableWormGraph::open(&dir),
            Err(DurableWormGraphError::Corrupt(_))
        ));
        let _ = fs::remove_dir_all(dir);
    }
}

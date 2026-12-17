//! WAL evidencial append-only com `fsync` e rollback atômico por truncamento em erro de escrita.

use crate::protocol::{EvidentialError, EvidentialWalStore, WalEntry};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// Metadados sidecar atômicos do WAL (`<wal_path>.meta.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalSidecarMeta {
    pub entry_count: u64,
    pub byte_len: u64,
}

/// Retorna o caminho canônico do arquivo de metadados sidecar (`<wal_path>.meta.json`).
pub fn sidecar_meta_path(wal_path: &Path) -> PathBuf {
    let mut os = wal_path.as_os_str().to_os_string();
    os.push(".meta.json");
    PathBuf::from(os)
}

/// Armazenamento WAL durável em NDJSON com escrita atômica e recuperação fail-closed.
pub struct FileEvidentialWal {
    path: PathBuf,
    meta_path: PathBuf,
    write_lock: Mutex<()>,
    full_scan_count: AtomicU64,
}

impl FileEvidentialWal {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EvidentialError> {
        let path = path.as_ref().to_path_buf();
        let meta_path = sidecar_meta_path(&path);
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    EvidentialError::Wal(format!(
                        "falha ao criar diretório do WAL {}: {e}",
                        parent.display()
                    ))
                })?;
            }
        }
        if !path.exists() {
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .map_err(|e| {
                    EvidentialError::Wal(format!("falha ao criar WAL {}: {e}", path.display()))
                })?;
            file.sync_all()
                .map_err(|e| EvidentialError::Wal(format!("falha no sync inicial do WAL: {e}")))?;
        }
        Ok(Self {
            path,
            meta_path,
            write_lock: Mutex::new(()),
            full_scan_count: AtomicU64::new(0),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn meta_path(&self) -> &Path {
        &self.meta_path
    }

    /// Contador diagnóstico de varreduras completas do arquivo NDJSON do WAL.
    pub fn full_scan_count(&self) -> u64 {
        self.full_scan_count.load(Ordering::Acquire)
    }
}

impl EvidentialWalStore for FileEvidentialWal {
    fn load_entries(&self) -> Result<Vec<WalEntry>, EvidentialError> {
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| EvidentialError::Wal("lock do WAL envenenado".into()))?;
        self.full_scan_count.fetch_add(1, Ordering::AcqRel);
        let file = File::open(&self.path).map_err(|e| {
            EvidentialError::Wal(format!("falha ao abrir WAL {}: {e}", self.path.display()))
        })?;
        let reader = BufReader::new(file);
        let mut entries = Vec::new();
        for (idx, line_res) in reader.lines().enumerate() {
            let line = line_res.map_err(|e| {
                EvidentialError::Wal(format!("erro de leitura na linha {} do WAL: {e}", idx + 1))
            })?;
            if line.trim().is_empty() {
                continue;
            }
            let entry: WalEntry = serde_json::from_str(&line).map_err(|e| {
                EvidentialError::Wal(format!(
                    "entrada WAL corrompida na linha {} (fail-closed): {e}",
                    idx + 1
                ))
            })?;
            entries.push(entry);
        }
        Ok(entries)
    }

    fn append_atomic(&self, entry: &WalEntry) -> Result<(), EvidentialError> {
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| EvidentialError::Wal("lock do WAL envenenado".into()))?;

        let mut encoded = serde_json::to_vec(entry)
            .map_err(|e| EvidentialError::Wal(format!("falha ao serializar entrada WAL: {e}")))?;
        encoded.push(b'\n');

        let prev_len = std::fs::metadata(&self.path)
            .map_err(|e| EvidentialError::Wal(format!("falha ao ler tamanho do WAL: {e}")))?
            .len();

        let mut file = OpenOptions::new()
            .append(true)
            .open(&self.path)
            .map_err(|e| EvidentialError::Wal(format!("falha ao abrir WAL para escrita: {e}")))?;

        let write_result = file.write_all(&encoded).and_then(|_| file.sync_all());

        if let Err(e) = write_result {
            let _ = file.set_len(prev_len);
            let _ = file.sync_all();
            return Err(EvidentialError::Wal(format!(
                "falha ao persistir WAL (truncado de volta para {prev_len} bytes): {e}"
            )));
        }

        Ok(())
    }

    fn len(&self) -> Result<u64, EvidentialError> {
        Ok(self.load_entries()?.len() as u64)
    }
}

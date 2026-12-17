//! WAL evidencial append-only com `fsync` e rollback atômico por truncamento em erro de escrita.

use crate::protocol::{EvidentialError, EvidentialWalStore, WalEntry};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// Armazenamento WAL durável em NDJSON com escrita atômica e recuperação fail-closed.
pub struct FileEvidentialWal {
    path: PathBuf,
    write_lock: Mutex<()>,
    entry_count: AtomicU64,
    full_scan_count: AtomicU64,
}

impl FileEvidentialWal {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EvidentialError> {
        let (wal, _entries) = Self::open_and_load(path)?;
        Ok(wal)
    }

    /// Abre o WAL evidencial e carrega todas as entradas existentes em uma única varredura.
    pub fn open_and_load(path: impl AsRef<Path>) -> Result<(Self, Vec<WalEntry>), EvidentialError> {
        let path = path.as_ref().to_path_buf();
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
        let wal = Self {
            path,
            write_lock: Mutex::new(()),
            entry_count: AtomicU64::new(0),
            full_scan_count: AtomicU64::new(0),
        };
        let entries = wal.load_entries()?;
        Ok((wal, entries))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Retorna quantas varreduras completas do arquivo WAL foram executadas desde a abertura.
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
        self.entry_count
            .store(entries.len() as u64, Ordering::Release);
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

        self.entry_count.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn len(&self) -> Result<u64, EvidentialError> {
        Ok(self.entry_count.load(Ordering::Acquire))
    }
}

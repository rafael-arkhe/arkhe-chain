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

struct WalHandleState {
    file: File,
    byte_len: u64,
}

/// Armazenamento WAL durável em NDJSON com escrita atômica, metadados sidecar e recuperação fail-closed.
pub struct FileEvidentialWal {
    path: PathBuf,
    meta_path: PathBuf,
    state: Mutex<WalHandleState>,
    entry_count: AtomicU64,
    full_scan_count: AtomicU64,
}

impl FileEvidentialWal {
    fn read_sidecar_meta(meta_path: &Path) -> Option<WalSidecarMeta> {
        let bytes = std::fs::read(meta_path).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    fn write_sidecar_atomic(
        meta_path: &Path,
        meta: &WalSidecarMeta,
    ) -> Result<(), EvidentialError> {
        let encoded = serde_json::to_vec(meta).map_err(|e| {
            EvidentialError::Wal(format!("falha ao serializar metadados sidecar do WAL: {e}"))
        })?;
        let mut tmp_os = meta_path.as_os_str().to_os_string();
        tmp_os.push(".tmp");
        let tmp_path = PathBuf::from(tmp_os);

        let write_res = (|| -> std::io::Result<()> {
            let mut tmp_file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)?;
            tmp_file.write_all(&encoded)?;
            tmp_file.sync_all()?;
            drop(tmp_file);
            std::fs::rename(&tmp_path, meta_path)?;
            Ok(())
        })();

        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(EvidentialError::Wal(format!(
                "falha ao persistir sidecar {} do WAL: {e}",
                meta_path.display()
            )));
        }
        Ok(())
    }

    fn scan_wal_file(path: &Path) -> Result<Vec<WalEntry>, EvidentialError> {
        let file = File::open(path).map_err(|e| {
            EvidentialError::Wal(format!("falha ao abrir WAL {}: {e}", path.display()))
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

        let existed = path.exists();
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| {
                EvidentialError::Wal(format!("falha ao abrir/criar WAL {}: {e}", path.display()))
            })?;
        if !existed {
            file.sync_all()
                .map_err(|e| EvidentialError::Wal(format!("falha no sync inicial do WAL: {e}")))?;
        }

        let actual_byte_len = file
            .metadata()
            .map_err(|e| EvidentialError::Wal(format!("falha ao ler metadados do WAL: {e}")))?
            .len();

        let (entry_count, initial_scans) = match Self::read_sidecar_meta(&meta_path) {
            Some(sidecar)
                if sidecar.byte_len == actual_byte_len
                    && (actual_byte_len == 0) == (sidecar.entry_count == 0) =>
            {
                (sidecar.entry_count, 0)
            }
            _ if actual_byte_len == 0 => {
                Self::write_sidecar_atomic(
                    &meta_path,
                    &WalSidecarMeta {
                        entry_count: 0,
                        byte_len: 0,
                    },
                )?;
                (0, 0)
            }
            _ => {
                let entries = Self::scan_wal_file(&path)?;
                let count = entries.len() as u64;
                Self::write_sidecar_atomic(
                    &meta_path,
                    &WalSidecarMeta {
                        entry_count: count,
                        byte_len: actual_byte_len,
                    },
                )?;
                (count, 1)
            }
        };

        Ok(Self {
            path,
            meta_path,
            state: Mutex::new(WalHandleState {
                file,
                byte_len: actual_byte_len,
            }),
            entry_count: AtomicU64::new(entry_count),
            full_scan_count: AtomicU64::new(initial_scans),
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
        let mut state = self
            .state
            .lock()
            .map_err(|_| EvidentialError::Wal("lock do WAL envenenado".into()))?;
        self.full_scan_count.fetch_add(1, Ordering::AcqRel);
        let entries = Self::scan_wal_file(&self.path)?;
        let actual_byte_len = state
            .file
            .metadata()
            .map_err(|e| EvidentialError::Wal(format!("falha ao ler tamanho do WAL: {e}")))?
            .len();
        let scanned_count = entries.len() as u64;
        let prev_count = self.entry_count.load(Ordering::Acquire);
        if scanned_count != prev_count || actual_byte_len != state.byte_len {
            Self::write_sidecar_atomic(
                &self.meta_path,
                &WalSidecarMeta {
                    entry_count: scanned_count,
                    byte_len: actual_byte_len,
                },
            )?;
            state.byte_len = actual_byte_len;
            self.entry_count.store(scanned_count, Ordering::Release);
        }
        Ok(entries)
    }

    fn append_atomic(&self, entry: &WalEntry) -> Result<(), EvidentialError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| EvidentialError::Wal("lock do WAL envenenado".into()))?;

        let mut encoded = serde_json::to_vec(entry)
            .map_err(|e| EvidentialError::Wal(format!("falha ao serializar entrada WAL: {e}")))?;
        encoded.push(b'\n');

        let prev_len = state.byte_len;
        let write_result = state
            .file
            .write_all(&encoded)
            .and_then(|_| state.file.sync_all());

        if let Err(e) = write_result {
            let _ = state.file.set_len(prev_len);
            let _ = state.file.sync_all();
            return Err(EvidentialError::Wal(format!(
                "falha ao persistir WAL (truncado de volta para {prev_len} bytes): {e}"
            )));
        }

        let new_byte_len = prev_len.checked_add(encoded.len() as u64).ok_or_else(|| {
            let _ = state.file.set_len(prev_len);
            let _ = state.file.sync_all();
            EvidentialError::Wal("overflow no deslocamento em bytes do WAL".into())
        })?;
        let prev_entries = self.entry_count.load(Ordering::Acquire);
        let new_entry_count = prev_entries.checked_add(1).ok_or_else(|| {
            let _ = state.file.set_len(prev_len);
            let _ = state.file.sync_all();
            EvidentialError::Wal("overflow no contador de entradas do WAL".into())
        })?;

        let meta = WalSidecarMeta {
            entry_count: new_entry_count,
            byte_len: new_byte_len,
        };
        if let Err(e) = Self::write_sidecar_atomic(&self.meta_path, &meta) {
            let _ = state.file.set_len(prev_len);
            let _ = state.file.sync_all();
            return Err(e);
        }

        state.byte_len = new_byte_len;
        self.entry_count.store(new_entry_count, Ordering::Release);
        Ok(())
    }

    fn len(&self) -> Result<u64, EvidentialError> {
        Ok(self.entry_count.load(Ordering::Acquire))
    }
}

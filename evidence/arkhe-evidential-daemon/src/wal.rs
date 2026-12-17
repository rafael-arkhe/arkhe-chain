//! WAL evidencial append-only com `fsync`, sincronização de diretório pai, recuperação de linha final truncada e rollback atômico em erro de escrita.

use crate::protocol::{EvidentialError, EvidentialWalStore, WalEntry, WalRecoveryReport};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Sincroniza (`fsync`) o descritor do diretório pai para garantir durabilidade da entrada de diretório após criação de arquivo.
pub(crate) fn sync_parent_dir(path: &Path) -> Result<(), std::io::Error> {
    #[cfg(unix)]
    {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let dir = File::open(parent)?;
        dir.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Armazenamento WAL durável em NDJSON com escrita atômica e recuperação fail-closed.
pub struct FileEvidentialWal {
    path: PathBuf,
    write_lock: Mutex<()>,
}

impl FileEvidentialWal {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EvidentialError> {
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
            sync_parent_dir(&path).map_err(|e| {
                EvidentialError::Wal(format!(
                    "falha ao sincronizar diretório pai do WAL {}: {e}",
                    path.display()
                ))
            })?;
        }
        Ok(Self {
            path,
            write_lock: Mutex::new(()),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl EvidentialWalStore for FileEvidentialWal {
    fn recover_and_load(&self) -> Result<(Vec<WalEntry>, WalRecoveryReport), EvidentialError> {
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| EvidentialError::Wal("lock do WAL envenenado".into()))?;
        let bytes = std::fs::read(&self.path).map_err(|e| {
            EvidentialError::Wal(format!("falha ao ler WAL {}: {e}", self.path.display()))
        })?;

        let mut entries = Vec::new();
        let mut offset = 0usize;
        let mut last_valid_end = 0usize;
        let mut line_num = 0usize;
        let mut truncated_tail_bytes = 0u64;

        while offset < bytes.len() {
            if let Some(rel_nl) = bytes[offset..].iter().position(|&b| b == b'\n') {
                line_num += 1;
                let line_slice = &bytes[offset..offset + rel_nl];
                let line_end = offset + rel_nl + 1;
                if line_slice.iter().all(|b| b.is_ascii_whitespace()) {
                    offset = line_end;
                    last_valid_end = line_end;
                    continue;
                }
                let entry: WalEntry = serde_json::from_slice(line_slice).map_err(|e| {
                    EvidentialError::Wal(format!(
                        "entrada WAL corrompida na linha {line_num} (fail-closed): {e}"
                    ))
                })?;
                let expected_seq = (entries.len() as u64).saturating_add(1);
                if entry.wal_sequence != expected_seq {
                    return Err(EvidentialError::Wal(format!(
                        "sequência WAL não contígua na linha {line_num} (esperado {expected_seq}, obtido {}; fail-closed)",
                        entry.wal_sequence
                    )));
                }
                entries.push(entry);
                offset = line_end;
                last_valid_end = line_end;
            } else {
                // Bytes finais sem terminador '\n' em EOF: linha truncada por queda abrupta.
                truncated_tail_bytes = (bytes.len() - last_valid_end) as u64;
                break;
            }
        }

        if truncated_tail_bytes > 0 {
            let file = OpenOptions::new()
                .write(true)
                .open(&self.path)
                .map_err(|e| {
                    EvidentialError::Wal(format!(
                        "falha ao abrir WAL {} para truncamento de recuperação: {e}",
                        self.path.display()
                    ))
                })?;
            file.set_len(last_valid_end as u64).map_err(|e| {
                EvidentialError::Wal(format!(
                    "falha ao truncar linha final incompleta do WAL {}: {e}",
                    self.path.display()
                ))
            })?;
            file.sync_all().map_err(|e| {
                EvidentialError::Wal(format!(
                    "falha no sync após truncamento de recuperação do WAL {}: {e}",
                    self.path.display()
                ))
            })?;
            tracing::warn!(
                wal_path = %self.path.display(),
                truncated_tail_bytes,
                recovered_size_bytes = last_valid_end as u64,
                entries_loaded = entries.len() as u64,
                "linha final truncada detectada no WAL evidencial na inicialização; arquivo truncado para o último limite válido de quebra de linha"
            );
        }

        let report = WalRecoveryReport {
            entries_loaded: entries.len() as u64,
            truncated_tail_bytes,
            recovered_size_bytes: last_valid_end as u64,
        };
        Ok((entries, report))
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
        Ok(self.recover_and_load()?.0.len() as u64)
    }
}

//! Página binária compartilhada de 64 bytes para leitura `O(1)` lock-free do kill switch
//! global entre processos (`AAE-5`, `CG-5`).
//!
//! Layout fixo de 64 bytes (little-endian):
//! - `[0..8]`: magic `"ARKHKS01"`
//! - `[8..12]`: versão do esquema (`1u32`)
//! - `[12]`: estado do kill switch (`0 = DISENGAGED`, `1 = ENGAGED`, `2 = UNAVAILABLE`)
//! - `[13..16]`: reservado (`0`)
//! - `[16..24]`: `epoch: u64` monotônico
//! - `[24..32]`: `updated_at_ns: i64`
//! - `[32..60]`: reservado (`0`)
//! - `[60..64]`: checksum `CRC32C` sobre os bytes `[0..60]`

use crate::authorized_action_executor::{
    crc32c, AuthenticatedOperator, GlobalKillSwitchState, KS_DISENGAGED, KS_ENGAGED, KS_UNAVAILABLE,
};
use crate::kill_switch_model::{evaluate_kill_switch, ObservedKillSwitch};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Magic de cabeçalho do arquivo compartilhado do kill switch.
const KILL_SWITCH_SHM_MAGIC: &[u8; 8] = b"ARKHKS01";
/// Versão canônica do layout binário de 64 bytes.
const KILL_SWITCH_SHM_VERSION: u32 = 1;
/// Tamanho fixo da página compartilhada do kill switch em bytes.
pub const KILL_SWITCH_SHM_BYTES: usize = 64;

/// Instantâneo verificado por `CRC32C` lido da página compartilhada do kill switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KillSwitchShmSnapshot {
    pub state: u8,
    pub epoch: u64,
    pub updated_at_ns: i64,
}

/// Deriva o caminho canônico da página compartilhada do kill switch a partir de `nonce_db_path`.
pub fn kill_switch_shm_path_for_db(db_path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.kill-switch-shm", db_path.display()))
}

fn encode_kill_switch_page(
    state: u8,
    epoch: u64,
    updated_at_ns: i64,
) -> [u8; KILL_SWITCH_SHM_BYTES] {
    let mut buf = [0u8; KILL_SWITCH_SHM_BYTES];
    buf[0..8].copy_from_slice(KILL_SWITCH_SHM_MAGIC);
    buf[8..12].copy_from_slice(&KILL_SWITCH_SHM_VERSION.to_le_bytes());
    buf[12] = state;
    buf[16..24].copy_from_slice(&epoch.to_le_bytes());
    buf[24..32].copy_from_slice(&updated_at_ns.to_le_bytes());
    let checksum = crc32c(&buf[0..60]);
    buf[60..64].copy_from_slice(&checksum.to_le_bytes());
    buf
}

fn decode_kill_switch_page(
    buf: &[u8; KILL_SWITCH_SHM_BYTES],
) -> Result<KillSwitchShmSnapshot, String> {
    if &buf[0..8] != KILL_SWITCH_SHM_MAGIC {
        return Err("magic inválido na página compartilhada do kill switch".into());
    }
    let version = u32::from_le_bytes(buf[8..12].try_into().unwrap());
    if version != KILL_SWITCH_SHM_VERSION {
        return Err(format!(
            "versão não suportada na página compartilhada do kill switch: {version}"
        ));
    }
    let stored_crc = u32::from_le_bytes(buf[60..64].try_into().unwrap());
    let computed_crc = crc32c(&buf[0..60]);
    if stored_crc != computed_crc {
        return Err("corrupção de checksum CRC32C na página compartilhada do kill switch".into());
    }
    let state = buf[12];
    if state != KS_DISENGAGED && state != KS_ENGAGED && state != KS_UNAVAILABLE {
        return Err(format!(
            "estado inválido ({state}) na página compartilhada do kill switch"
        ));
    }
    let epoch = u64::from_le_bytes(buf[16..24].try_into().unwrap());
    let updated_at_ns = i64::from_le_bytes(buf[24..32].try_into().unwrap());
    Ok(KillSwitchShmSnapshot {
        state,
        epoch,
        updated_at_ns,
    })
}

#[cfg(unix)]
fn write_page_at_zero(file: &File, buf: &[u8; KILL_SWITCH_SHM_BYTES]) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.write_all_at(buf, 0)
}

#[cfg(unix)]
fn read_page_at_zero(file: &File, buf: &mut [u8; KILL_SWITCH_SHM_BYTES]) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, 0)
}

#[cfg(not(unix))]
fn write_page_at_zero(mut file: &File, buf: &[u8; KILL_SWITCH_SHM_BYTES]) -> std::io::Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    file.seek(SeekFrom::Start(0))?;
    file.write_all(buf)
}

#[cfg(not(unix))]
fn read_page_at_zero(
    mut file: &File,
    buf: &mut [u8; KILL_SWITCH_SHM_BYTES],
) -> std::io::Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(buf)
}

/// Espelho compartilhado de 64 bytes para leitura lock-free (`O(1)`) e atualização
/// atômica cross-process do estado do kill switch global.
pub struct KillSwitchShm {
    path: PathBuf,
    file: File,
}

impl KillSwitchShm {
    /// Abre ou inicializa a página compartilhada de 64 bytes sincronizada com o estado do SQLite.
    pub fn open_or_init(
        path: impl Into<PathBuf>,
        initial_state: u8,
        initial_epoch: u64,
        updated_at_ns: i64,
    ) -> Result<Self, String> {
        let path = path.into();
        if path.as_os_str().is_empty() {
            return Err("caminho da página compartilhada do kill switch vazio".into());
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| {
                format!(
                    "falha ao abrir página compartilhada do kill switch em {}: {e}",
                    path.display()
                )
            })?;

        let meta_len = file
            .metadata()
            .map_err(|e| format!("falha ao inspecionar metadados do kill switch shm: {e}"))?
            .len();

        let shm = Self { path, file };
        if meta_len == 0 {
            shm.file
                .set_len(KILL_SWITCH_SHM_BYTES as u64)
                .map_err(|e| format!("falha ao dimensionar página do kill switch shm: {e}"))?;
            shm.write_state(initial_state, initial_epoch, updated_at_ns)?;
        } else if meta_len < KILL_SWITCH_SHM_BYTES as u64 {
            return Err(format!(
                "página compartilhada do kill switch truncada: {meta_len} bytes"
            ));
        } else {
            let existing = shm.read_snapshot()?;
            if initial_epoch >= existing.epoch {
                shm.write_state(initial_state, initial_epoch, updated_at_ns)?;
            }
        }
        Ok(shm)
    }

    /// Abre uma página compartilhada existente (usada por processos supervisores externos).
    pub fn open_existing(path: impl Into<PathBuf>) -> Result<Self, String> {
        let path = path.into();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|e| {
                format!(
                    "falha ao abrir página compartilhada existente do kill switch em {}: {e}",
                    path.display()
                )
            })?;
        let shm = Self { path, file };
        let _ = shm.read_snapshot()?;
        Ok(shm)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Lê e valida por `CRC32C` o estado atual do kill switch em `O(1)` sem mutex.
    pub fn read_snapshot(&self) -> Result<KillSwitchShmSnapshot, String> {
        let mut buf = [0u8; KILL_SWITCH_SHM_BYTES];
        read_page_at_zero(&self.file, &mut buf)
            .map_err(|e| format!("falha ao ler página compartilhada do kill switch: {e}"))?;
        match decode_kill_switch_page(&buf) {
            Ok(snap) => Ok(snap),
            Err(_) => {
                // Nova tentativa única para tolerar eventual escrita concorrente cross-process.
                read_page_at_zero(&self.file, &mut buf).map_err(|e| {
                    format!("falha ao reler página compartilhada do kill switch: {e}")
                })?;
                decode_kill_switch_page(&buf)
            }
        }
    }

    /// Lê apenas o código de estado do kill switch (`KS_DISENGAGED`, `KS_ENGAGED`, `KS_UNAVAILABLE`).
    #[inline]
    pub fn read_state_code(&self) -> u8 {
        match self.read_snapshot() {
            Ok(snap) => snap.state,
            Err(_) => KS_UNAVAILABLE,
        }
    }

    /// Grava atomicamente a página de 64 bytes com novo estado, `epoch` e `CRC32C`.
    pub fn write_state(&self, state: u8, epoch: u64, updated_at_ns: i64) -> Result<(), String> {
        let page = encode_kill_switch_page(state, epoch, updated_at_ns);
        write_page_at_zero(&self.file, &page)
            .map_err(|e| format!("falha ao gravar página compartilhada do kill switch: {e}"))?;
        self.file
            .sync_data()
            .map_err(|e| format!("falha no fdatasync da página compartilhada do kill switch: {e}"))
    }
}

/// Engaja o kill switch global a partir de um processo supervisor externo conectado ao mesmo
/// banco SQLite (`locking_mode = NORMAL`) e à mesma página compartilhada de 64 bytes.
pub fn engage_kill_switch_external(
    db_path: &Path,
    operator: &AuthenticatedOperator,
    reason: &str,
    now_ns: i64,
) -> Result<GlobalKillSwitchState, String> {
    toggle_kill_switch_external(db_path, true, operator, reason, now_ns)
}

/// Desengaja o kill switch global a partir de um processo supervisor externo conectado ao mesmo
/// banco SQLite (`locking_mode = NORMAL`) e à mesma página compartilhada de 64 bytes.
pub fn disengage_kill_switch_external(
    db_path: &Path,
    operator: &AuthenticatedOperator,
    reason: &str,
    now_ns: i64,
) -> Result<GlobalKillSwitchState, String> {
    toggle_kill_switch_external(db_path, false, operator, reason, now_ns)
}

fn toggle_kill_switch_external(
    db_path: &Path,
    engage: bool,
    operator: &AuthenticatedOperator,
    reason: &str,
    now_ns: i64,
) -> Result<GlobalKillSwitchState, String> {
    if operator.as_str().trim().is_empty() || reason.trim().is_empty() {
        return Err("operador e motivo são obrigatórios para alternar o kill switch".into());
    }
    let mut conn = Connection::open(db_path).map_err(|e| {
        format!(
            "supervisor falhou ao abrir nonce_db {}: {e}",
            db_path.display()
        )
    })?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|e| format!("supervisor falhou ao configurar busy_timeout: {e}"))?;
    conn.execute_batch(
        "PRAGMA locking_mode = NORMAL;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;",
    )
    .map_err(|e| format!("supervisor falhou ao configurar PRAGMAs do SQLite: {e}"))?;

    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| format!("supervisor falhou ao iniciar transação do kill switch: {e}"))?;

    let row: Option<(i64, i64)> = tx
        .query_row(
            "SELECT engaged, epoch FROM broker_global_kill_switch WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| format!("kill_switch_state_unavailable: {e}"))?;
    let Some((raw_engaged, raw_epoch)) = row else {
        return Err("kill_switch_state_unavailable: linha singleton ausente".into());
    };
    if matches!(
        evaluate_kill_switch(Some(raw_engaged)),
        ObservedKillSwitch::Unavailable
    ) {
        return Err(format!("kill_switch_state_corrupted: {raw_engaged}"));
    }
    let current_epoch = u64::try_from(raw_epoch)
        .map_err(|_| format!("kill_switch_state_corrupted: epoch {raw_epoch}"))?;
    let next_epoch = current_epoch
        .checked_add(1)
        .ok_or_else(|| "overflow de epoch no kill switch".to_owned())?;
    let engaged_int = i64::from(engage);

    let updated = tx
        .execute(
            "UPDATE broker_global_kill_switch
             SET engaged = ?1, reason = ?2, updated_by = ?3, updated_at_ns = ?4, epoch = ?5
             WHERE id = 1",
            params![
                engaged_int,
                reason,
                operator.as_str(),
                now_ns,
                next_epoch as i64
            ],
        )
        .map_err(|e| format!("supervisor falhou ao atualizar kill switch: {e}"))?;
    if updated != 1 {
        return Err("kill_switch_state_unavailable: linha singleton ausente".into());
    }
    tx.execute(
        "INSERT INTO broker_kill_switch_audit(epoch, engaged, operator, reason, updated_at_ns)
         VALUES(?1, ?2, ?3, ?4, ?5)",
        params![
            next_epoch as i64,
            engaged_int,
            operator.as_str(),
            reason,
            now_ns
        ],
    )
    .map_err(|e| format!("supervisor falhou ao gravar auditoria do kill switch: {e}"))?;
    tx.commit()
        .map_err(|e| format!("supervisor falhou ao confirmar transação do kill switch: {e}"))?;

    let shm_path = kill_switch_shm_path_for_db(db_path);
    let state_code = if engage { KS_ENGAGED } else { KS_DISENGAGED };
    let shm = KillSwitchShm::open_or_init(&shm_path, state_code, next_epoch, now_ns)?;
    shm.write_state(state_code, next_epoch, now_ns)?;

    Ok(GlobalKillSwitchState {
        engaged: engage,
        reason: reason.to_owned(),
        updated_by: operator.as_str().to_owned(),
        updated_at_ns: now_ns,
        epoch: next_epoch,
    })
}

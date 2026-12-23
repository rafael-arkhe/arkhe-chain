//! Página compartilhada de 64 bytes para espelhamento cross-process do kill switch global.
//!
//! Usa mapeamento compartilhado somente-leitura (`mmap(MAP_SHARED, PROT_READ)`) isolado
//! em [`crate::kill_switch_mmap`] com leitura atômica zero-syscall de 64 bits
//! (`epoch || state` e cache line completa de 8 palavras `AtomicU64` + validação `CRC32C`),
//! permitindo leitura `O(1)` lock-free e sem syscalls no Gate 0 de
//! `AuthorizedActionExecutor::execute` e acionamento imediato por processos supervisores
//! externos em conjunto com SQLite em `PRAGMA locking_mode = NORMAL`.

use crate::authorized_action_executor::crc32c;
use crate::broker_sqlite::{AuthenticatedOperator, GlobalKillSwitchState};
use crate::kill_switch_mmap::MappedKillSwitchPage;
use crate::kill_switch_model::{evaluate_kill_switch, ObservedKillSwitch};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;

/// Erros normativos da página compartilhada de 64 bytes do kill switch.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum KillSwitchShmError {
    /// Escrita rejeitada porque `epoch` regrediu ou tentou desengajar no mesmo `epoch` de um estado engajado/indisponível.
    #[error(
        "escrita obsoleta rejeitada na página SHM do kill switch: \
         epoch atual={current_epoch} (estado={current_state}), \
         tentativa epoch={attempted_epoch} (estado={attempted_state})"
    )]
    StaleEpochRejected {
        current_epoch: u64,
        current_state: u8,
        attempted_epoch: u64,
        attempted_state: u8,
    },
    /// Erro de E/S ao abrir, bloquear, ler, gravar ou sincronizar a página SHM.
    #[error("{0}")]
    Io(String),
    /// Página SHM corrompida, truncada ou com checksum CRC32C inválido.
    #[error("{0}")]
    Corrupted(String),
}

/// Magic de 8 bytes da página compartilhada do kill switch.
const KS_SHM_MAGIC: &[u8; 8] = b"ARKHKS01";
/// Versão canônica do layout binário de 64 bytes.
const KS_SHM_VERSION: u32 = 1;
/// Tamanho fixo da página compartilhada (1 cache line = 64 bytes).
pub const KS_SHM_PAGE_BYTES: usize = 64;
/// Número de palavras atômicas de 64 bits que compõem a página de 64 bytes.
pub const KS_SHM_PAGE_WORDS: usize = KS_SHM_PAGE_BYTES / 8;
/// Deslocamento (em bytes) da palavra atômica de 64 bits `epoch || state` na página SHM.
pub const KS_SHM_PACKED_OFFSET: usize = 32;
/// Valor máximo de `epoch` representável na palavra atômica empacotada de 64 bits (62 bits).
pub const KS_SHM_MAX_EPOCH: u64 = (1u64 << 62) - 1;

/// Códigos normativos de estado na página compartilhada.
pub const KS_SHM_DISENGAGED: u8 = 0;
pub const KS_SHM_ENGAGED: u8 = 1;
pub const KS_SHM_UNAVAILABLE: u8 = 2;

/// Empacota `(state, epoch)` em uma palavra atômica de 64 bits (`(epoch << 2) | state`).
#[inline]
pub const fn pack_epoch_state(state: u8, epoch: u64) -> Option<u64> {
    if state > KS_SHM_UNAVAILABLE || epoch > KS_SHM_MAX_EPOCH {
        return None;
    }
    Some((epoch << 2) | (state as u64))
}

/// Desempacota `(state, epoch)` a partir de uma palavra atômica de 64 bits (`(epoch << 2) | state`).
#[inline]
pub const fn unpack_epoch_state(packed: u64) -> Option<(u8, u64)> {
    let state = (packed & 0b11) as u8;
    if state > KS_SHM_UNAVAILABLE {
        return None;
    }
    Some((state, packed >> 2))
}

/// Contrato de leitura zero-syscall sobre a página compartilhada de 64 bytes do kill switch.
///
/// Implementações devem garantir leituras atômicas com ordenação `Acquire`, sem invocar
/// syscalls (`pread`/`read`) no caminho quente do `Gate0`.
pub trait KillSwitchPageReader: Send + Sync {
    /// Lê atomicamente a palavra de 64 bits `epoch || state` (offset 32) com `Acquire`.
    fn read_packed_epoch_state(&self) -> u64;

    /// Lê atomicamente as 8 palavras de 64 bits da cache line mapeada (64 bytes) com `Acquire`.
    fn read_page_words(&self) -> [u64; KS_SHM_PAGE_WORDS];
}

/// Deriva o caminho canônico da página compartilhada de 64 bytes a partir de `nonce_db_path`.
pub fn kill_switch_shm_path_for_db(db_path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.kill-switch-shm", db_path.display()))
}

#[cfg(unix)]
fn write_page_at(file: &File, buf: &[u8; KS_SHM_PAGE_BYTES]) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.write_all_at(buf, 0)
}

#[cfg(not(unix))]
fn write_page_at(mut file: &File, buf: &[u8; KS_SHM_PAGE_BYTES]) -> std::io::Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    file.seek(SeekFrom::Start(0))?;
    file.write_all(buf)
}

fn is_monotonic_transition_allowed(
    current_state: u8,
    current_epoch: u64,
    next_state: u8,
    next_epoch: u64,
) -> bool {
    if next_epoch < current_epoch {
        return false;
    }
    if next_epoch == current_epoch
        && next_state == KS_SHM_DISENGAGED
        && current_state != KS_SHM_DISENGAGED
    {
        return false;
    }
    true
}

struct FileLockGuard<'a>(&'a File);

impl<'a> FileLockGuard<'a> {
    fn acquire(file: &'a File) -> Result<Self, KillSwitchShmError> {
        file.lock().map_err(|e| {
            KillSwitchShmError::Io(format!(
                "falha ao adquirir lock exclusivo na página SHM do kill switch: {e}"
            ))
        })?;
        Ok(Self(file))
    }
}

impl Drop for FileLockGuard<'_> {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn encode_page(state: u8, epoch: u64, updated_at_ns: i64) -> [u8; KS_SHM_PAGE_BYTES] {
    let mut buf = [0u8; KS_SHM_PAGE_BYTES];
    buf[0..8].copy_from_slice(KS_SHM_MAGIC);
    buf[8..12].copy_from_slice(&KS_SHM_VERSION.to_le_bytes());
    buf[12] = state;
    buf[16..24].copy_from_slice(&epoch.to_le_bytes());
    buf[24..32].copy_from_slice(&updated_at_ns.to_le_bytes());
    if let Some(packed) = pack_epoch_state(state, epoch) {
        buf[KS_SHM_PACKED_OFFSET..KS_SHM_PACKED_OFFSET + 8].copy_from_slice(&packed.to_le_bytes());
    }
    let checksum = crc32c(&buf[0..60]);
    buf[60..64].copy_from_slice(&checksum.to_le_bytes());
    buf
}

#[inline]
fn words_to_page_bytes(words: &[u64; KS_SHM_PAGE_WORDS]) -> [u8; KS_SHM_PAGE_BYTES] {
    let mut buf = [0u8; KS_SHM_PAGE_BYTES];
    for (idx, word) in words.iter().enumerate() {
        let start = idx * 8;
        buf[start..start + 8].copy_from_slice(&word.to_le_bytes());
    }
    buf
}

fn decode_page(buf: &[u8; KS_SHM_PAGE_BYTES]) -> Result<(u8, u64, i64), String> {
    if &buf[0..8] != KS_SHM_MAGIC {
        return Err("magic inválido na página compartilhada do kill switch".into());
    }
    let version = u32::from_le_bytes(buf[8..12].try_into().unwrap());
    if version != KS_SHM_VERSION {
        return Err(format!(
            "versão não suportada na página compartilhada do kill switch: {version}"
        ));
    }
    let stored_crc = u32::from_le_bytes(buf[60..64].try_into().unwrap());
    let computed_crc = crc32c(&buf[0..60]);
    if stored_crc != computed_crc {
        return Err("checksum CRC32C inválido na página compartilhada do kill switch".into());
    }
    let state = buf[12];
    if state > KS_SHM_UNAVAILABLE {
        return Err(format!(
            "estado inválido na página compartilhada do kill switch: {state}"
        ));
    }
    let epoch = u64::from_le_bytes(buf[16..24].try_into().unwrap());
    let updated_at_ns = i64::from_le_bytes(buf[24..32].try_into().unwrap());
    let packed = u64::from_le_bytes(
        buf[KS_SHM_PACKED_OFFSET..KS_SHM_PACKED_OFFSET + 8]
            .try_into()
            .unwrap(),
    );
    if packed != 0 && unpack_epoch_state(packed) != Some((state, epoch)) {
        return Err(
            "palavra atômica empacotada (epoch || state) inconsistente na página compartilhada do kill switch"
                .into(),
        );
    }
    Ok((state, epoch, updated_at_ns))
}

/// Espelho compartilhado de 64 bytes (`kill_switch_state`, `epoch`, `CRC32C`) entre processos,
/// lido em espaço de usuário sem syscalls via página mapeada (`MappedKillSwitchPage`).
pub struct KillSwitchShm {
    path: PathBuf,
    file: File,
    page: MappedKillSwitchPage,
}

impl KillSwitchShm {
    /// Abre ou inicializa a página compartilhada de 64 bytes vinculada ao banco SQLite.
    ///
    /// Se o arquivo já existir com estado válido de época maior ou igual, preserva o estado
    /// mais recente; se estiver vazio, grava o estado inicial com `sync_data()`.
    pub fn open_or_init(
        path: impl Into<PathBuf>,
        initial_state: u8,
        initial_epoch: u64,
        initial_updated_at_ns: i64,
    ) -> Result<Self, String> {
        let path = path.into();
        if path.as_os_str().is_empty() {
            return Err("caminho da página compartilhada do kill switch vazio".into());
        }
        let mut open_opts = OpenOptions::new();
        open_opts
            .read(true)
            .write(true)
            .create(true)
            .truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open_opts.mode(0o600);
        }
        let file = open_opts.open(&path).map_err(|e| {
            format!(
                "falha ao abrir página compartilhada do kill switch em {}: {e}",
                path.display()
            )
        })?;

        let page = {
            let _lock = FileLockGuard::acquire(&file).map_err(|e| e.to_string())?;
            let meta_len = file
                .metadata()
                .map_err(|e| {
                    format!("falha ao inspecionar metadados da página do kill switch: {e}")
                })?
                .len();
            if meta_len == 0 {
                file.set_len(KS_SHM_PAGE_BYTES as u64)
                    .map_err(|e| format!("falha ao alocar página de 64B do kill switch: {e}"))?;
                let page_bytes = encode_page(initial_state, initial_epoch, initial_updated_at_ns);
                write_page_at(&file, &page_bytes).map_err(|e| {
                    format!("falha ao gravar página compartilhada do kill switch: {e}")
                })?;
                file.sync_data().map_err(|e| {
                    format!("falha no fdatasync da página compartilhada do kill switch: {e}")
                })?;
                MappedKillSwitchPage::map_readonly(&file).map_err(|e| {
                    format!("falha ao mapear página compartilhada do kill switch: {e}")
                })?
            } else {
                if meta_len < KS_SHM_PAGE_BYTES as u64 {
                    return Err("página compartilhada do kill switch truncada (< 64 bytes)".into());
                }
                let mapped = MappedKillSwitchPage::map_readonly(&file).map_err(|e| {
                    format!("falha ao mapear página compartilhada do kill switch: {e}")
                })?;
                let buf = words_to_page_bytes(&mapped.read_page_words());
                let (existing_state, existing_epoch, _) = decode_page(&buf)?;
                if is_monotonic_transition_allowed(
                    existing_state,
                    existing_epoch,
                    initial_state,
                    initial_epoch,
                ) && (initial_epoch > existing_epoch || initial_state != existing_state)
                {
                    let page_bytes =
                        encode_page(initial_state, initial_epoch, initial_updated_at_ns);
                    write_page_at(&file, &page_bytes).map_err(|e| {
                        format!("falha ao gravar página compartilhada do kill switch: {e}")
                    })?;
                    file.sync_data().map_err(|e| {
                        format!("falha no fdatasync da página compartilhada do kill switch: {e}")
                    })?;
                }
                mapped
            }
        };
        Ok(Self { path, file, page })
    }

    /// Abre uma página compartilhada existente sem reinicializar o conteúdo.
    pub fn open_existing(path: impl Into<PathBuf>) -> Result<Self, String> {
        let path = path.into();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|e| {
                format!(
                    "falha ao abrir página compartilhada existente em {}: {e}",
                    path.display()
                )
            })?;
        let page = MappedKillSwitchPage::map_readonly(&file).map_err(|e| {
            format!("falha ao mapear página compartilhada existente do kill switch: {e}")
        })?;
        let shm = Self { path, file, page };
        let _ = shm.read_state()?;
        Ok(shm)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Retorna o leitor zero-syscall subjacente ([`KillSwitchPageReader`]).
    #[inline]
    pub fn page_reader(&self) -> &dyn KillSwitchPageReader {
        &self.page
    }

    /// Leitura `O(1)` lock-free e zero-syscall em espaço de usuário via página mapeada
    /// (`AtomicU64::load(Acquire)`) com validação `CRC32C` e consistência da palavra `epoch || state`.
    ///
    /// Retenta brevemente até 3 vezes em caso de escrita concorrente cross-process
    /// antes de falhar fechado (`Err`).
    #[inline]
    pub fn read_state(&self) -> Result<(u8, u64), String> {
        let mut last_err = String::new();
        for _ in 0..3 {
            let words = self.page.read_page_words();
            let buf = words_to_page_bytes(&words);
            match decode_page(&buf) {
                Ok((state, epoch, _updated_at_ns)) => return Ok((state, epoch)),
                Err(e) => {
                    last_err = e;
                    std::hint::spin_loop();
                }
            }
        }
        Err(last_err)
    }

    /// Atualiza monotonicamente os 64 bytes da página compartilhada com `CRC32C` e `fdatasync`,
    /// sob lock exclusivo de arquivo (`flock`), rejeitando regressão de `epoch` ou
    /// desengajamento no mesmo `epoch` com [`KillSwitchShmError::StaleEpochRejected`].
    pub fn write_state_monotonic(
        &self,
        state: u8,
        epoch: u64,
        updated_at_ns: i64,
    ) -> Result<(), KillSwitchShmError> {
        if state > KS_SHM_UNAVAILABLE {
            return Err(KillSwitchShmError::Corrupted(format!(
                "estado inválido solicitado para a página SHM do kill switch: {state}"
            )));
        }
        let _lock = FileLockGuard::acquire(&self.file)?;
        let (current_state, current_epoch) =
            self.read_state().map_err(KillSwitchShmError::Corrupted)?;
        if !is_monotonic_transition_allowed(current_state, current_epoch, state, epoch) {
            return Err(KillSwitchShmError::StaleEpochRejected {
                current_epoch,
                current_state,
                attempted_epoch: epoch,
                attempted_state: state,
            });
        }
        let page = encode_page(state, epoch, updated_at_ns);
        write_page_at(&self.file, &page).map_err(|e| {
            KillSwitchShmError::Io(format!(
                "falha ao gravar página compartilhada do kill switch: {e}"
            ))
        })?;
        self.file.sync_data().map_err(|e| {
            KillSwitchShmError::Io(format!(
                "falha no fdatasync da página compartilhada do kill switch: {e}"
            ))
        })
    }
}

/// Aciona ou desengaja o kill switch global a partir de um processo supervisor externo,
/// gravando em `broker_global_kill_switch` + `broker_kill_switch_audit` (SQLite em
/// `PRAGMA locking_mode = NORMAL`) e atualizando atomicamente a página compartilhada de 64 bytes.
pub fn update_cross_process_kill_switch(
    db_path: &Path,
    engage: bool,
    operator: &AuthenticatedOperator,
    reason: &str,
    now_ns: i64,
) -> Result<GlobalKillSwitchState, String> {
    if operator.as_str().trim().is_empty() || reason.trim().is_empty() {
        return Err("operador e motivo são obrigatórios para alternar o kill switch".into());
    }
    let mut conn =
        Connection::open(db_path).map_err(|e| format!("falha ao abrir nonce_db externo: {e}"))?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|e| format!("falha ao configurar busy_timeout externo: {e}"))?;
    conn.execute_batch(
        "PRAGMA locking_mode = NORMAL;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;",
    )
    .map_err(|e| format!("falha ao configurar pragmas SQLite externos: {e}"))?;

    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| format!("falha na transação cross-process do kill switch: {e}"))?;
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
        .map_err(|e| format!("falha ao atualizar kill switch cross-process: {e}"))?;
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
    .map_err(|e| format!("falha ao auditar kill switch cross-process: {e}"))?;
    tx.commit()
        .map_err(|e| format!("falha ao confirmar kill switch cross-process: {e}"))?;

    let shm_path = kill_switch_shm_path_for_db(db_path);
    let state_code = if engage {
        KS_SHM_ENGAGED
    } else {
        KS_SHM_DISENGAGED
    };
    let shm = KillSwitchShm::open_or_init(&shm_path, state_code, next_epoch, now_ns)?;
    shm.write_state_monotonic(state_code, next_epoch, now_ns)
        .map_err(|e| e.to_string())?;

    Ok(GlobalKillSwitchState {
        engaged: engage,
        reason: reason.to_owned(),
        updated_by: operator.as_str().to_owned(),
        updated_at_ns: now_ns,
        epoch: next_epoch,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_shm_path(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "arkhe-ks-shm-{tag}-{}.kill-switch-shm",
            uuid::Uuid::new_v4()
        ))
    }

    #[test]
    fn stale_disengage_cannot_clobber_newer_engage_epoch() {
        let shm_path = temp_shm_path("stale-disengage");
        let shm = KillSwitchShm::open_or_init(&shm_path, KS_SHM_ENGAGED, 10, 10_000)
            .expect("abertura inicial do SHM deve ter sucesso");

        // 1. Escrita com epoch menor (disengage antigo) deve ser rejeitada com StaleEpochRejected.
        let err_older = shm
            .write_state_monotonic(KS_SHM_DISENGAGED, 9, 11_000)
            .expect_err("disengage com epoch antigo deve falhar com StaleEpochRejected");
        assert!(
            matches!(
                err_older,
                KillSwitchShmError::StaleEpochRejected {
                    current_epoch: 10,
                    current_state: KS_SHM_ENGAGED,
                    attempted_epoch: 9,
                    attempted_state: KS_SHM_DISENGAGED,
                }
            ),
            "erro inesperado para epoch antigo: {err_older:?}"
        );

        // 2. Tentativa de ENGAGED -> DISENGAGED no mesmo epoch também deve ser rejeitada.
        let err_same_epoch = shm
            .write_state_monotonic(KS_SHM_DISENGAGED, 10, 12_000)
            .expect_err("ENGAGED -> DISENGAGED no mesmo epoch deve falhar com StaleEpochRejected");
        assert!(
            matches!(
                err_same_epoch,
                KillSwitchShmError::StaleEpochRejected {
                    current_epoch: 10,
                    current_state: KS_SHM_ENGAGED,
                    attempted_epoch: 10,
                    attempted_state: KS_SHM_DISENGAGED,
                }
            ),
            "erro inesperado para ENGAGED -> DISENGAGED no mesmo epoch: {err_same_epoch:?}"
        );

        // Estado persistido no SHM deve permanecer intacto (ENGAGED, epoch 10).
        let (state, epoch) = shm.read_state().expect("leitura do SHM deve ter sucesso");
        assert_eq!(state, KS_SHM_ENGAGED);
        assert_eq!(epoch, 10);

        // 3. Reabertura com initial_epoch == existing_epoch e DISENGAGED não pode sobrescrever ENGAGED.
        let reopened = KillSwitchShm::open_or_init(&shm_path, KS_SHM_DISENGAGED, 10, 13_000)
            .expect("open_or_init deve preservar estado mais restritivo");
        let (reopened_state, reopened_epoch) = reopened.read_state().unwrap();
        assert_eq!(reopened_state, KS_SHM_ENGAGED);
        assert_eq!(reopened_epoch, 10);

        // 4. Desengajamento com epoch estritamente maior (11) deve ser aceito.
        shm.write_state_monotonic(KS_SHM_DISENGAGED, 11, 14_000)
            .expect("disengage com epoch estritamente maior deve ser aceito");
        assert_eq!(shm.read_state().unwrap(), (KS_SHM_DISENGAGED, 11));
        assert_eq!(
            unpack_epoch_state(shm.page_reader().read_packed_epoch_state()),
            Some((KS_SHM_DISENGAGED, 11))
        );

        let _ = std::fs::remove_file(&shm_path);
    }

    #[test]
    fn mapped_page_observes_external_writer_and_rejects_packed_mismatch() {
        let shm_path = temp_shm_path("mmap-external");
        let reader_shm = KillSwitchShm::open_or_init(&shm_path, KS_SHM_DISENGAGED, 1, 1_000)
            .expect("abertura inicial do SHM");
        let writer_shm = KillSwitchShm::open_existing(&shm_path).expect("abertura externa do SHM");

        writer_shm
            .write_state_monotonic(KS_SHM_ENGAGED, 2, 2_000)
            .expect("escrita externa monotônica");
        assert_eq!(
            reader_shm.read_state().unwrap(),
            (KS_SHM_ENGAGED, 2),
            "leitura zero-syscall via mmap deve refletir escrita externa imediatamente"
        );
        assert_eq!(
            unpack_epoch_state(reader_shm.page_reader().read_packed_epoch_state()),
            Some((KS_SHM_ENGAGED, 2))
        );

        // Página com palavra empacotada inconsistente (mas CRC32C válido) deve falhar fechado.
        let mut tampered = encode_page(KS_SHM_DISENGAGED, 3, 3_000);
        let forged_packed = pack_epoch_state(KS_SHM_ENGAGED, 99).unwrap();
        tampered[KS_SHM_PACKED_OFFSET..KS_SHM_PACKED_OFFSET + 8]
            .copy_from_slice(&forged_packed.to_le_bytes());
        let crc = crc32c(&tampered[0..60]);
        tampered[60..64].copy_from_slice(&crc.to_le_bytes());
        write_page_at(&writer_shm.file, &tampered).unwrap();
        assert!(
            reader_shm.read_state().is_err(),
            "divergência entre palavra empacotada (epoch || state) e cabeçalho deve falhar fechado"
        );

        let _ = std::fs::remove_file(&shm_path);
    }
}

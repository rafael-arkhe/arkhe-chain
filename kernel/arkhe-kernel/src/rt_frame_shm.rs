//! Ring-buffer em memória compartilhada (`RtFrameShm`) para enfileiramento lock-free
//! de quadros de tempo real (`1 kHz`, orçamento `<= 100 µs` / `<= 1000 µs`) e group commit
//! adaptativo no `MmapNonceJournal` (`AAE-6`).
//!
//! Mantém `#![deny(unsafe_code)]` usando slots de palavras atômicas de 64 bits
//! (`[AtomicU64; RT_FRAME_PAYLOAD_WORDS]`) com máquina de estados atômica por slot
//! (`EMPTY -> WRITING -> READY -> CONSUMING`) e espelhamento opcional em arquivo SHM
//! protegido por `CRC32C`.

use crate::authorized_action_executor::crc32c;
use crate::authorized_action_executor::CachePadded;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use thiserror::Error;

/// Magic de 8 bytes do cabeçalho do ring-buffer SHM em tempo real (`RtFrameShm`).
pub const RT_FRAME_SHM_MAGIC: &[u8; 8] = b"ARKHRT01";

/// Versão canônica do layout binário do ring-buffer `RtFrameShm`.
pub const RT_FRAME_SHM_VERSION: u32 = 1;

/// Número fixo de slots no ring-buffer lock-free (potência de 2 para indexação O(1) por máscara,
/// alinhado ao limite padrão de `16_384` entradas pendentes de checkpoint).
pub const RT_FRAME_SHM_SLOT_COUNT: usize = 16_384;

/// Número de palavras `u64` por slot de payload (`20 * 8 = 160` bytes, alinhado a `DurableNonceEntry`).
pub const RT_FRAME_PAYLOAD_WORDS: usize = 20;

/// Tamanho fixo do payload bruto de cada quadro em bytes (`160` bytes).
pub const RT_FRAME_PAYLOAD_BYTES: usize = RT_FRAME_PAYLOAD_WORDS * 8;

/// Tamanho fixo de cada cabeçalho de arquivo SHM em bytes (`64` bytes, 1 cache line).
pub const RT_FRAME_SHM_HEADER_BYTES: usize = 64;

/// Estados atômicos da máquina de estados de cada slot do ring-buffer.
pub const RT_SLOT_EMPTY: u8 = 0;
pub const RT_SLOT_WRITING: u8 = 1;
pub const RT_SLOT_READY: u8 = 2;
pub const RT_SLOT_CONSUMING: u8 = 3;

/// Classificação do quadro enfileirado no ring-buffer `RtFrameShm`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RtFrameKind {
    /// Reserva durável `UNCERTAIN` que exige `fdatasync` síncrono pré-despacho (`AAE-2`, `AAE-3`).
    NonceReserveSync = 1,
    /// Marcação de conclusão `COMPLETED` acumulada para flush em lote (`AAE-3`).
    NonceCompleteDeferred = 2,
    /// Quadro de telemetria / ciclo RT 1 kHz.
    ControlCycleFrame = 3,
}

impl RtFrameKind {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::NonceReserveSync),
            2 => Some(Self::NonceCompleteDeferred),
            3 => Some(Self::ControlCycleFrame),
            _ => None,
        }
    }
}

/// Erros normativos do ring-buffer em memória compartilhada `RtFrameShm`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RtFrameShmError {
    /// Caminho do arquivo SHM vazio ou inacessível.
    #[error("erro de E/S no ring-buffer RtFrameShm: {0}")]
    Io(String),
    /// Cabeçalho ou slot corrompido / checksum `CRC32C` inválido.
    #[error("corrupção detectada no ring-buffer RtFrameShm: {0}")]
    Corrupted(String),
    /// Ring-buffer saturado sem espaço disponível no momento.
    #[error("ring-buffer RtFrameShm saturado (capacidade {capacity} slots)")]
    Full { capacity: usize },
}

/// Quadro imutável de entrada/saída trafegado pelo ring-buffer `RtFrameShm`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtFrameRecord {
    pub ticket: u64,
    pub kind: RtFrameKind,
    pub payload: [u8; RT_FRAME_PAYLOAD_BYTES],
}

/// Slot atômico fixo do ring-buffer lock-free (`#![deny(unsafe_code)]`).
pub struct RtFrameSlot {
    pub(crate) sequence: AtomicU64,
    pub(crate) state: AtomicU8,
    pub(crate) kind: AtomicU8,
    pub(crate) ticket: AtomicU64,
    pub(crate) words: [AtomicU64; RT_FRAME_PAYLOAD_WORDS],
}

impl RtFrameSlot {
    pub(crate) fn new_empty(initial_sequence: u64) -> Self {
        Self {
            sequence: AtomicU64::new(initial_sequence),
            state: AtomicU8::new(RT_SLOT_EMPTY),
            kind: AtomicU8::new(0),
            ticket: AtomicU64::new(0),
            words: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    #[inline]
    fn write_payload(&self, payload: &[u8; RT_FRAME_PAYLOAD_BYTES]) {
        for (i, slot_word) in self.words.iter().enumerate() {
            let base = i * 8;
            let word = u64::from_le_bytes([
                payload[base],
                payload[base + 1],
                payload[base + 2],
                payload[base + 3],
                payload[base + 4],
                payload[base + 5],
                payload[base + 6],
                payload[base + 7],
            ]);
            slot_word.store(word, Ordering::Relaxed);
        }
    }

    #[inline]
    fn read_payload(&self) -> [u8; RT_FRAME_PAYLOAD_BYTES] {
        let mut payload = [0u8; RT_FRAME_PAYLOAD_BYTES];
        for (i, slot_word) in self.words.iter().enumerate() {
            let bytes = slot_word.load(Ordering::Relaxed).to_le_bytes();
            let base = i * 8;
            payload[base..base + 8].copy_from_slice(&bytes);
        }
        payload
    }
}

/// Deriva o caminho canônico do arquivo SHM do ring-buffer a partir de `journal_path`.
pub fn rt_frame_shm_path_for_journal(journal_path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.rt-frame-shm", journal_path.display()))
}

fn encode_shm_header(slot_count: u32, completed_ticket: u64) -> [u8; RT_FRAME_SHM_HEADER_BYTES] {
    let mut buf = [0u8; RT_FRAME_SHM_HEADER_BYTES];
    buf[0..8].copy_from_slice(RT_FRAME_SHM_MAGIC);
    buf[8..12].copy_from_slice(&RT_FRAME_SHM_VERSION.to_le_bytes());
    buf[12..16].copy_from_slice(&slot_count.to_le_bytes());
    buf[16..24].copy_from_slice(&completed_ticket.to_le_bytes());
    let checksum = crc32c(&buf[0..60]);
    buf[60..64].copy_from_slice(&checksum.to_le_bytes());
    buf
}

/// Decodifica e valida um cabeçalho binário bruto (`64` bytes) de `RtFrameShm`
/// verificando magic `ARKHRT01`, versão canônica, `CRC32C` e capacidade de slots.
pub fn decode_shm_header_bytes(buf: &[u8]) -> Result<(u32, u64), RtFrameShmError> {
    let header: &[u8; RT_FRAME_SHM_HEADER_BYTES] = buf.try_into().map_err(|_| {
        RtFrameShmError::Corrupted(format!(
            "cabeçalho RtFrameShm com comprimento inválido: esperado {RT_FRAME_SHM_HEADER_BYTES}, obtido {}",
            buf.len()
        ))
    })?;
    decode_shm_header(header)
}

fn decode_shm_header(buf: &[u8; RT_FRAME_SHM_HEADER_BYTES]) -> Result<(u32, u64), RtFrameShmError> {
    if &buf[0..8] != RT_FRAME_SHM_MAGIC {
        return Err(RtFrameShmError::Corrupted(
            "magic inválido no cabeçalho de RtFrameShm".into(),
        ));
    }
    let version = u32::from_le_bytes(buf[8..12].try_into().unwrap());
    if version != RT_FRAME_SHM_VERSION {
        return Err(RtFrameShmError::Corrupted(format!(
            "versão não suportada em RtFrameShm: {version}"
        )));
    }
    let stored_crc = u32::from_le_bytes(buf[60..64].try_into().unwrap());
    let computed_crc = crc32c(&buf[0..60]);
    if stored_crc != computed_crc {
        return Err(RtFrameShmError::Corrupted(
            "checksum CRC32C inválido no cabeçalho de RtFrameShm".into(),
        ));
    }
    let slot_count = u32::from_le_bytes(buf[12..16].try_into().unwrap());
    if slot_count as usize != RT_FRAME_SHM_SLOT_COUNT {
        return Err(RtFrameShmError::Corrupted(format!(
            "capacidade divergente em RtFrameShm: esperado {RT_FRAME_SHM_SLOT_COUNT}, obtido {slot_count}"
        )));
    }
    let completed_ticket = u64::from_le_bytes(buf[16..24].try_into().unwrap());
    Ok((slot_count, completed_ticket))
}

#[cfg(unix)]
fn write_header_at(file: &File, buf: &[u8; RT_FRAME_SHM_HEADER_BYTES]) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.write_all_at(buf, 0)
}

#[cfg(unix)]
fn read_header_at(file: &File, buf: &mut [u8; RT_FRAME_SHM_HEADER_BYTES]) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, 0)
}

#[cfg(not(unix))]
fn write_header_at(mut file: &File, buf: &[u8; RT_FRAME_SHM_HEADER_BYTES]) -> std::io::Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    file.seek(SeekFrom::Start(0))?;
    file.write_all(buf)
}

#[cfg(not(unix))]
fn read_header_at(
    mut file: &File,
    buf: &mut [u8; RT_FRAME_SHM_HEADER_BYTES],
) -> std::io::Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(buf)
}

/// Ring-buffer lock-free em memória compartilhada (`RtFrameShm`) para enfileiramento
/// MPSC de baixíssima latência e group commit adaptativo sem `Mutex`/`Condvar`.
pub struct RtFrameShm {
    pub(crate) path: Option<PathBuf>,
    pub(crate) backing_file: Option<File>,
    pub(crate) slots: Box<[RtFrameSlot]>,
    pub(crate) producer_ticket: CachePadded<AtomicU64>,
    pub(crate) consumer_ticket: CachePadded<AtomicU64>,
    pub(crate) completed_ticket: CachePadded<AtomicU64>,
}

impl RtFrameShm {
    fn alloc_slots() -> Box<[RtFrameSlot]> {
        (0..RT_FRAME_SHM_SLOT_COUNT)
            .map(|idx| RtFrameSlot::new_empty(idx as u64))
            .collect::<Vec<_>>()
            .into_boxed_slice()
    }

    /// Cria uma instância em memória de `RtFrameShm` (sem arquivo de respaldo em disco).
    pub fn new_in_memory() -> Self {
        Self {
            path: None,
            backing_file: None,
            slots: Self::alloc_slots(),
            producer_ticket: CachePadded(AtomicU64::new(0)),
            consumer_ticket: CachePadded(AtomicU64::new(0)),
            completed_ticket: CachePadded(AtomicU64::new(0)),
        }
    }

    /// Abre ou inicializa o arquivo SHM de respaldo com cabeçalho `RT_FRAME_SHM_MAGIC` e `CRC32C`.
    pub fn open_or_init(path: impl Into<PathBuf>) -> Result<Self, RtFrameShmError> {
        let path = path.into();
        if path.as_os_str().is_empty() {
            return Err(RtFrameShmError::Io(
                "caminho do arquivo SHM RtFrameShm vazio".into(),
            ));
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
            RtFrameShmError::Io(format!(
                "falha ao abrir arquivo SHM RtFrameShm em {}: {e}",
                path.display()
            ))
        })?;

        let meta_len = file
            .metadata()
            .map_err(|e| {
                RtFrameShmError::Io(format!("falha ao inspecionar metadados de RtFrameShm: {e}"))
            })?
            .len();

        if meta_len == 0 {
            let header = encode_shm_header(RT_FRAME_SHM_SLOT_COUNT as u32, 0);
            write_header_at(&file, &header).map_err(|e| {
                RtFrameShmError::Io(format!("falha ao gravar cabeçalho de RtFrameShm: {e}"))
            })?;
        } else if meta_len < RT_FRAME_SHM_HEADER_BYTES as u64 {
            return Err(RtFrameShmError::Corrupted(format!(
                "arquivo SHM RtFrameShm truncado ({meta_len} bytes)"
            )));
        } else {
            let mut header_buf = [0u8; RT_FRAME_SHM_HEADER_BYTES];
            read_header_at(&file, &mut header_buf).map_err(|e| {
                RtFrameShmError::Io(format!("falha ao ler cabeçalho de RtFrameShm: {e}"))
            })?;
            let _ = decode_shm_header(&header_buf)?;
        }

        Ok(Self {
            path: Some(path),
            backing_file: Some(file),
            slots: Self::alloc_slots(),
            producer_ticket: CachePadded(AtomicU64::new(0)),
            consumer_ticket: CachePadded(AtomicU64::new(0)),
            completed_ticket: CachePadded(AtomicU64::new(0)),
        })
    }

    /// Retorna `true` se houver quadros produzidos ainda não drenados pelo consumidor.
    #[inline]
    pub fn has_pending(&self) -> bool {
        self.producer_ticket.load(Ordering::Acquire) > self.consumer_ticket.load(Ordering::Acquire)
    }

    /// Retorna o caminho do arquivo SHM de respaldo, quando configurado.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Retorna o último ticket confirmado como persistido de forma durável.
    #[inline]
    pub fn completed_ticket(&self) -> u64 {
        self.completed_ticket.load(Ordering::Acquire)
    }

    /// Retorna o próximo ticket já emitido pelos produtores.
    #[inline]
    pub fn issued_ticket(&self) -> u64 {
        self.producer_ticket.load(Ordering::Acquire)
    }

    /// Enfileira um quadro de forma estritamente não-bloqueante (*bounded lock-free*, CAS Vyukov
    /// bounded MPMC), retornando o ticket monotônico atribuído (`>= 1`).
    ///
    /// Quando o ring-buffer estiver saturado (`RT_FRAME_SHM_SLOT_COUNT` slots pendentes
    /// ainda não drenados), retorna imediatamente `Err(RtFrameShmError::Full { capacity: RT_FRAME_SHM_SLOT_COUNT })`
    /// sem avançar `producer_ticket`.
    pub fn enqueue_lock_free(
        &self,
        kind: RtFrameKind,
        payload: &[u8; RT_FRAME_PAYLOAD_BYTES],
    ) -> Result<u64, RtFrameShmError> {
        let mut pos = self.producer_ticket.load(Ordering::Relaxed);
        let (slot, ticket) = loop {
            let idx = (pos as usize) & (RT_FRAME_SHM_SLOT_COUNT - 1);
            let slot = &self.slots[idx];
            let seq = slot.sequence.load(Ordering::Acquire);
            let diff = seq.wrapping_sub(pos) as i64;
            if diff == 0 {
                let next = pos.wrapping_add(1);
                match self.producer_ticket.compare_exchange_weak(
                    pos,
                    next,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break (slot, next),
                    Err(next_pos) => {
                        pos = next_pos;
                        std::hint::spin_loop();
                    }
                }
            } else if diff < 0 {
                return Err(RtFrameShmError::Full {
                    capacity: RT_FRAME_SHM_SLOT_COUNT,
                });
            } else {
                std::hint::spin_loop();
                pos = self.producer_ticket.load(Ordering::Relaxed);
            }
        };

        slot.state.store(RT_SLOT_WRITING, Ordering::Relaxed);
        slot.write_payload(payload);
        slot.ticket.store(ticket, Ordering::Relaxed);
        slot.kind.store(kind as u8, Ordering::Relaxed);
        slot.state.store(RT_SLOT_READY, Ordering::Relaxed);
        slot.sequence.store(ticket, Ordering::Release);
        Ok(ticket)
    }

    /// Drena todos os quadros prontos em ordem contígua de ticket para o lote do líder,
    /// falhando fechado (`Err(RtFrameShmError::Corrupted(_))`) caso algum slot contenha
    /// discriminante `RtFrameKind` inválido.
    pub fn drain_ready_into(
        &self,
        out: &mut Vec<RtFrameRecord>,
        max_items: usize,
    ) -> Result<u64, RtFrameShmError> {
        let mut next_pos = self.consumer_ticket.load(Ordering::Relaxed);
        let limit = max_items.min(RT_FRAME_SHM_SLOT_COUNT);

        while out.len() < limit {
            let idx = (next_pos as usize) & (RT_FRAME_SHM_SLOT_COUNT - 1);
            let slot = &self.slots[idx];

            if slot.sequence.load(Ordering::Acquire) != next_pos + 1 {
                if !out.is_empty() || self.producer_ticket.load(Ordering::Acquire) <= next_pos {
                    break;
                }
                // Produtor já reivindicou `next_pos` e está concluindo a escrita das 20 palavras.
                let mut spins = 0u32;
                while slot.sequence.load(Ordering::Acquire) != next_pos + 1 {
                    spins = spins.saturating_add(1);
                    if spins < 256 {
                        std::hint::spin_loop();
                    } else {
                        std::thread::yield_now();
                    }
                }
            }

            let raw_kind = slot.kind.load(Ordering::Relaxed);
            let kind = match RtFrameKind::from_u8(raw_kind) {
                Some(kind) => kind,
                None => {
                    self.consumer_ticket.store(next_pos, Ordering::Release);
                    return Err(RtFrameShmError::Corrupted(format!(
                        "tipo de quadro inválido em RtFrameShm no slot {idx} (ticket {}): raw_kind={raw_kind}",
                        next_pos + 1
                    )));
                }
            };

            slot.state.store(RT_SLOT_CONSUMING, Ordering::Relaxed);
            let payload = slot.read_payload();
            let ticket = next_pos + 1;
            slot.state.store(RT_SLOT_EMPTY, Ordering::Relaxed);
            slot.sequence
                .store(next_pos + RT_FRAME_SHM_SLOT_COUNT as u64, Ordering::Release);

            out.push(RtFrameRecord {
                ticket,
                kind,
                payload,
            });
            next_pos += 1;
        }

        self.consumer_ticket.store(next_pos, Ordering::Release);
        Ok(next_pos)
    }

    /// Alias explícito fail-closed para [`Self::drain_ready_into`].
    ///
    /// Drena todos os quadros prontos em ordem contígua de ticket para o lote do líder,
    /// falhando fechado com [`RtFrameShmError::Corrupted`] caso algum slot apresente
    /// `RtFrameKind` inválido.
    pub fn try_drain_ready_into(
        &self,
        out: &mut Vec<RtFrameRecord>,
        max_items: usize,
    ) -> Result<u64, RtFrameShmError> {
        self.drain_ready_into(out, max_items)
    }

    /// Publica o avanço do último ticket durável (`completed_ticket`) para liberar seguidores.
    #[inline]
    pub fn publish_completed(&self, ticket: u64) {
        self.completed_ticket.store(ticket, Ordering::Release);
    }

    /// Persiste o cabeçalho SHM com o último `completed_ticket` protegido por `CRC32C`.
    pub fn sync_header(&self) -> Result<(), RtFrameShmError> {
        if let Some(file) = &self.backing_file {
            let header = encode_shm_header(
                RT_FRAME_SHM_SLOT_COUNT as u32,
                self.completed_ticket.load(Ordering::Acquire),
            );
            write_header_at(file, &header).map_err(|e| {
                RtFrameShmError::Io(format!("falha ao sincronizar cabeçalho de RtFrameShm: {e}"))
            })?;
        }
        Ok(())
    }
}

impl Drop for RtFrameShm {
    fn drop(&mut self) {
        let _ = self.sync_header();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn enqueue_lock_free_fails_closed_when_ring_is_full_and_recovers_after_drain() {
        let shm = RtFrameShm::new_in_memory();
        let payload = [0xABu8; RT_FRAME_PAYLOAD_BYTES];

        for i in 0..RT_FRAME_SHM_SLOT_COUNT {
            let ticket = shm
                .enqueue_lock_free(RtFrameKind::NonceReserveSync, &payload)
                .expect("enfileiramento dentro da capacidade deve ter sucesso");
            assert_eq!(ticket, (i + 1) as u64);
        }

        let err = shm
            .enqueue_lock_free(RtFrameKind::NonceReserveSync, &payload)
            .expect_err("ring-buffer saturado deve falhar fechado sem travar");
        assert_eq!(
            err,
            RtFrameShmError::Full {
                capacity: RT_FRAME_SHM_SLOT_COUNT,
            }
        );
        assert_eq!(shm.issued_ticket(), RT_FRAME_SHM_SLOT_COUNT as u64);

        let mut drained = Vec::with_capacity(1);
        let consumed = shm
            .try_drain_ready_into(&mut drained, 1)
            .expect("drenagem de slot válido deve ter sucesso");
        assert_eq!(consumed, 1);
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].ticket, 1);
        assert_eq!(drained[0].kind, RtFrameKind::NonceReserveSync);

        let next_ticket = shm
            .enqueue_lock_free(RtFrameKind::ControlCycleFrame, &payload)
            .expect("após drenar um slot, novo enfileiramento deve ter sucesso");
        assert_eq!(next_ticket, (RT_FRAME_SHM_SLOT_COUNT + 1) as u64);
    }

    #[test]
    fn enqueue_lock_free_concurrent_producers_bound_at_capacity_without_deadlock() {
        let shm = Arc::new(RtFrameShm::new_in_memory());
        let threads = 4usize;
        let per_thread = (RT_FRAME_SHM_SLOT_COUNT / threads) + 64;
        let mut handles = Vec::with_capacity(threads);

        for tid in 0..threads {
            let shm_clone = Arc::clone(&shm);
            handles.push(std::thread::spawn(move || {
                let payload = [tid as u8; RT_FRAME_PAYLOAD_BYTES];
                let mut accepted = Vec::new();
                let mut full_errors = 0usize;
                for _ in 0..per_thread {
                    match shm_clone.enqueue_lock_free(RtFrameKind::NonceCompleteDeferred, &payload)
                    {
                        Ok(ticket) => accepted.push(ticket),
                        Err(RtFrameShmError::Full { capacity }) => {
                            assert_eq!(capacity, RT_FRAME_SHM_SLOT_COUNT);
                            full_errors += 1;
                        }
                        Err(other) => panic!("erro inesperado no enqueue concorrente: {other:?}"),
                    }
                }
                (accepted, full_errors)
            }));
        }

        let mut all_tickets = Vec::with_capacity(RT_FRAME_SHM_SLOT_COUNT);
        let mut total_full = 0usize;
        for handle in handles {
            let (accepted, full_errors) = handle
                .join()
                .expect("thread produtora não deve entrar em panic");
            all_tickets.extend(accepted);
            total_full += full_errors;
        }

        assert_eq!(all_tickets.len(), RT_FRAME_SHM_SLOT_COUNT);
        assert_eq!(total_full, threads * 64);
        assert_eq!(shm.issued_ticket(), RT_FRAME_SHM_SLOT_COUNT as u64);
        all_tickets.sort_unstable();
        assert_eq!(
            all_tickets,
            (1..=RT_FRAME_SHM_SLOT_COUNT as u64).collect::<Vec<_>>()
        );
    }

    #[test]
    fn try_drain_ready_into_fails_closed_on_corrupted_kind() {
        let shm = RtFrameShm::new_in_memory();
        let payload_ok = [0x11u8; RT_FRAME_PAYLOAD_BYTES];
        let payload_bad = [0x22u8; RT_FRAME_PAYLOAD_BYTES];

        assert_eq!(
            shm.enqueue_lock_free(RtFrameKind::NonceReserveSync, &payload_ok)
                .unwrap(),
            1
        );
        assert_eq!(
            shm.enqueue_lock_free(RtFrameKind::NonceCompleteDeferred, &payload_bad)
                .unwrap(),
            2
        );

        // Corrompe deliberadamente o discriminante `kind` do segundo slot (ticket 2).
        shm.slots[1].kind.store(0xFF, Ordering::Release);

        let mut out = Vec::with_capacity(4);
        let err = shm
            .try_drain_ready_into(&mut out, 4)
            .expect_err("kind corrompido deve falhar fechado em try_drain_ready_into");
        assert!(
            matches!(err, RtFrameShmError::Corrupted(ref msg) if msg.contains("raw_kind=255")),
            "erro inesperado: {err:?}"
        );
        assert_eq!(
            out.len(),
            1,
            "apenas o quadro válido anterior deve ter sido drenado"
        );
        assert_eq!(out[0].ticket, 1);
        assert_eq!(out[0].kind, RtFrameKind::NonceReserveSync);

        // Nova tentativa deve continuar falhando fechado no mesmo slot corrompido.
        out.clear();
        let second_err = shm
            .try_drain_ready_into(&mut out, 4)
            .expect_err("slot corrompido não deve ser silenciosamente pulado");
        assert!(matches!(second_err, RtFrameShmError::Corrupted(_)));
        assert!(out.is_empty());
    }

    #[test]
    fn enqueue_lock_free_returns_full_without_advancing_ticket_when_ring_saturated() {
        let ring = RtFrameShm::new_in_memory();
        let payload = [0xA5u8; RT_FRAME_PAYLOAD_BYTES];

        for expected_ticket in 1..=(RT_FRAME_SHM_SLOT_COUNT as u64) {
            let ticket = ring
                .enqueue_lock_free(RtFrameKind::ControlCycleFrame, &payload)
                .expect("enfileiramento até a capacidade do ring-buffer deve suceder");
            assert_eq!(ticket, expected_ticket);
        }
        assert_eq!(ring.issued_ticket(), RT_FRAME_SHM_SLOT_COUNT as u64);

        let err = ring
            .enqueue_lock_free(RtFrameKind::ControlCycleFrame, &payload)
            .expect_err("16.385ª chamada deve retornar Full sem travar");
        assert_eq!(
            err,
            RtFrameShmError::Full {
                capacity: RT_FRAME_SHM_SLOT_COUNT
            }
        );
        assert_eq!(
            ring.issued_ticket(),
            RT_FRAME_SHM_SLOT_COUNT as u64,
            "producer_ticket não pode avançar quando o ring-buffer está saturado"
        );

        let mut drained = Vec::with_capacity(64);
        let last_ticket = ring
            .drain_ready_into(&mut drained, 64)
            .expect("drenagem de quadros válidos deve suceder");
        assert_eq!(drained.len(), 64);
        assert_eq!(last_ticket, 64);

        let next_ticket = ring
            .enqueue_lock_free(RtFrameKind::NonceCompleteDeferred, &payload)
            .expect("re-enfileiramento após drenagem deve suceder");
        assert_eq!(next_ticket, (RT_FRAME_SHM_SLOT_COUNT as u64) + 1);
        assert_eq!(ring.issued_ticket(), (RT_FRAME_SHM_SLOT_COUNT as u64) + 1);
    }

    #[test]
    fn drain_ready_into_rejects_corrupted_frame_kind_fail_closed() {
        let ring = RtFrameShm::new_in_memory();
        let payload = [0x5Au8; RT_FRAME_PAYLOAD_BYTES];

        let ticket = ring
            .enqueue_lock_free(RtFrameKind::NonceReserveSync, &payload)
            .expect("enfileiramento inicial deve suceder");
        assert_eq!(ticket, 1);

        // Corrompe o discriminante kind do slot 0 para um valor inválido (0xFF).
        ring.slots[0].kind.store(0xFF, Ordering::Release);

        let mut drained = Vec::with_capacity(16);
        let err = ring
            .drain_ready_into(&mut drained, 16)
            .expect_err("discriminante kind corrompido deve falhar fechado com Corrupted");
        assert!(
            matches!(err, RtFrameShmError::Corrupted(ref msg) if msg.contains("slot 0") && msg.contains("255")),
            "erro inesperado para kind corrompido: {err:?}"
        );
        assert!(drained.is_empty());
    }
}

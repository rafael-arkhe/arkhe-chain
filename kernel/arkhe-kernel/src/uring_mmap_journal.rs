//! Journal binário append-only sobre `mmap` (`MAP_SHARED`) com reserva lock-free via
//! `AtomicU64::fetch_add` e barreira durável pré-despacho em lote operada por worker `io_uring`
//! (`IORING_OP_FSYNC` com `IORING_FSYNC_DATASYNC`).
//!
//! Todo código `unsafe` de `mmap`/`munmap` e syscalls `io_uring` permanece encapsulado
//! exclusivamente neste módulo, preservando `#![deny(unsafe_code)]` em `lib.rs`.

#![allow(unsafe_code)]

use crate::authorized_action_executor::{
    decode_journal_entry, decode_journal_header, encode_journal_entry, encode_journal_header,
    BlockedCode, DurableNonceEntry, DurableNonceJournal, NonceRecordState, UncertainActionRecord,
    DEFAULT_JOURNAL_CAPACITY_ENTRIES, JOURNAL_ENTRY_BYTES, JOURNAL_HEADER_BYTES,
};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};

// Constantes ABI Linux `io_uring` (uapi/linux/io_uring.h).
const IORING_OP_FSYNC: u8 = 3;
const IORING_FSYNC_DATASYNC: u32 = 1;
const IORING_ENTER_GETEVENTS: u32 = 1;
const IORING_OFF_SQ_RING: libc::off_t = 0;
const IORING_OFF_CQ_RING: libc::off_t = 0x0800_0000;
const IORING_OFF_SQES: libc::off_t = 0x1000_0000;

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct IoSqringOffsets {
    head: u32,
    tail: u32,
    ring_mask: u32,
    ring_entries: u32,
    flags: u32,
    dropped: u32,
    array: u32,
    resv1: u32,
    user_addr: u64,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct IoCqringOffsets {
    head: u32,
    tail: u32,
    ring_mask: u32,
    ring_entries: u32,
    overflow: u32,
    cqes: u32,
    flags: u32,
    resv1: u32,
    user_addr: u64,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct IoUringParams {
    sq_entries: u32,
    cq_entries: u32,
    flags: u32,
    sq_thread_cpu: u32,
    sq_thread_idle: u32,
    features: u32,
    wq_fd: u32,
    resv: [u32; 3],
    sq_off: IoSqringOffsets,
    cq_off: IoCqringOffsets,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct IoUringSqe {
    opcode: u8,
    flags: u8,
    ioprio: u16,
    fd: i32,
    off_or_addr2: u64,
    addr_or_splice_off_in: u64,
    len: u32,
    op_flags: u32,
    user_data: u64,
    buf_index_or_group: u16,
    personality: u16,
    splice_fd_in: i32,
    pad2: [u64; 2],
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct IoUringCqe {
    user_data: u64,
    res: i32,
    flags: u32,
}

/// Anel mínimo `io_uring` dedicado a submissões `IORING_OP_FSYNC | IORING_FSYNC_DATASYNC`.
struct UringFdatasyncRing {
    ring_fd: libc::c_int,
    sq_ptr: *mut u8,
    sq_size: usize,
    cq_ptr: *mut u8,
    cq_size: usize,
    sqes_ptr: *mut IoUringSqe,
    sqes_size: usize,
    sq_tail_off: usize,
    sq_mask: u32,
    sq_array_off: usize,
    cq_head_off: usize,
    cq_tail_off: usize,
    cq_mask: u32,
    cqes_off: usize,
    next_user_data: u64,
}

// SAFETY: `UringFdatasyncRing` é movido para a thread dedicada do worker e nunca compartilhado.
unsafe impl Send for UringFdatasyncRing {}

impl UringFdatasyncRing {
    fn new(entries: u32) -> Result<Self, String> {
        let mut params = IoUringParams::default();
        // SAFETY: `SYS_io_uring_setup` recebe `entries` e um ponteiro válido para `IoUringParams`.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_io_uring_setup,
                entries as libc::c_uint,
                &mut params as *mut IoUringParams,
            )
        };
        if fd < 0 {
            return Err(format!(
                "falha em io_uring_setup: {}",
                std::io::Error::last_os_error()
            ));
        }
        let ring_fd = fd as libc::c_int;

        let sq_size = params.sq_off.array as usize
            + (params.sq_entries as usize) * std::mem::size_of::<u32>();
        let cq_size = params.cq_off.cqes as usize
            + (params.cq_entries as usize) * std::mem::size_of::<IoUringCqe>();
        let sqes_size = (params.sq_entries as usize) * std::mem::size_of::<IoUringSqe>();

        // SAFETY: mapeamentos padrão documentados da ABI `io_uring` em Linux.
        let sq_ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                sq_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_POPULATE,
                ring_fd,
                IORING_OFF_SQ_RING,
            )
        };
        if sq_ptr == libc::MAP_FAILED {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::close(ring_fd);
            }
            return Err(format!("falha ao mapear SQ ring do io_uring: {err}"));
        }

        let cq_ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                cq_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_POPULATE,
                ring_fd,
                IORING_OFF_CQ_RING,
            )
        };
        if cq_ptr == libc::MAP_FAILED {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::munmap(sq_ptr, sq_size);
                libc::close(ring_fd);
            }
            return Err(format!("falha ao mapear CQ ring do io_uring: {err}"));
        }

        let sqes_ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                sqes_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_POPULATE,
                ring_fd,
                IORING_OFF_SQES,
            )
        };
        if sqes_ptr == libc::MAP_FAILED {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::munmap(cq_ptr, cq_size);
                libc::munmap(sq_ptr, sq_size);
                libc::close(ring_fd);
            }
            return Err(format!("falha ao mapear SQEs do io_uring: {err}"));
        }

        // SAFETY: `ring_mask` está dentro da região mapeada `sq_ptr`/`cq_ptr`.
        let sq_mask = unsafe { *(sq_ptr.add(params.sq_off.ring_mask as usize) as *const u32) };
        let cq_mask = unsafe { *(cq_ptr.add(params.cq_off.ring_mask as usize) as *const u32) };

        Ok(Self {
            ring_fd,
            sq_ptr: sq_ptr as *mut u8,
            sq_size,
            cq_ptr: cq_ptr as *mut u8,
            cq_size,
            sqes_ptr: sqes_ptr as *mut IoUringSqe,
            sqes_size,
            sq_tail_off: params.sq_off.tail as usize,
            sq_mask,
            sq_array_off: params.sq_off.array as usize,
            cq_head_off: params.cq_off.head as usize,
            cq_tail_off: params.cq_off.tail as usize,
            cq_mask,
            cqes_off: params.cq_off.cqes as usize,
            next_user_data: 1,
        })
    }

    fn fdatasync(&mut self, target_fd: libc::c_int) -> Result<(), String> {
        let user_data = self.next_user_data;
        self.next_user_data = self.next_user_data.wrapping_add(1).max(1);

        // SAFETY: ponteiros pertencem aos anéis mapeados exclusivamente por esta thread.
        unsafe {
            let sq_tail_atom = &*(self.sq_ptr.add(self.sq_tail_off) as *const AtomicU32);
            let tail = sq_tail_atom.load(Ordering::Relaxed);
            let idx = tail & self.sq_mask;

            let sqe = IoUringSqe {
                opcode: IORING_OP_FSYNC,
                fd: target_fd,
                op_flags: IORING_FSYNC_DATASYNC,
                user_data,
                ..IoUringSqe::default()
            };
            ptr::write(self.sqes_ptr.add(idx as usize), sqe);

            let array_slot = self.sq_ptr.add(self.sq_array_off) as *mut u32;
            ptr::write(array_slot.add(idx as usize), idx);

            sq_tail_atom.store(tail.wrapping_add(1), Ordering::Release);

            loop {
                let rc = libc::syscall(
                    libc::SYS_io_uring_enter,
                    self.ring_fd,
                    1u32,
                    1u32,
                    IORING_ENTER_GETEVENTS,
                    ptr::null::<libc::c_void>(),
                    0usize,
                );
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(format!("falha em io_uring_enter (fdatasync): {err}"));
                }
                break;
            }

            let cq_head_atom = &*(self.cq_ptr.add(self.cq_head_off) as *const AtomicU32);
            let cq_tail_atom = &*(self.cq_ptr.add(self.cq_tail_off) as *const AtomicU32);
            let mut head = cq_head_atom.load(Ordering::Relaxed);
            let mut tail = cq_tail_atom.load(Ordering::Acquire);
            while head == tail {
                let rc = libc::syscall(
                    libc::SYS_io_uring_enter,
                    self.ring_fd,
                    0u32,
                    1u32,
                    IORING_ENTER_GETEVENTS,
                    ptr::null::<libc::c_void>(),
                    0usize,
                );
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(format!("falha ao aguardar CQE io_uring: {err}"));
                }
                tail = cq_tail_atom.load(Ordering::Acquire);
            }

            let cqes_base = self.cq_ptr.add(self.cqes_off) as *const IoUringCqe;
            let cqe = ptr::read(cqes_base.add((head & self.cq_mask) as usize));
            head = head.wrapping_add(1);
            cq_head_atom.store(head, Ordering::Release);

            if cqe.res < 0 {
                return Err(format!("IORING_OP_FDATASYNC falhou com errno {}", -cqe.res));
            }
        }
        Ok(())
    }
}

impl Drop for UringFdatasyncRing {
    fn drop(&mut self) {
        // SAFETY: cada região foi mapeada com `mmap` na inicialização.
        unsafe {
            if !self.sqes_ptr.is_null() {
                libc::munmap(self.sqes_ptr as *mut libc::c_void, self.sqes_size);
            }
            if !self.cq_ptr.is_null() {
                libc::munmap(self.cq_ptr as *mut libc::c_void, self.cq_size);
            }
            if !self.sq_ptr.is_null() {
                libc::munmap(self.sq_ptr as *mut libc::c_void, self.sq_size);
            }
            if self.ring_fd >= 0 {
                libc::close(self.ring_fd);
            }
        }
    }
}

struct MappedJournalRegion {
    ptr: *mut u8,
    len: usize,
    capacity_entries: u64,
    slot_ready: Vec<AtomicU8>,
}

// SAFETY: escritas em slots distintos são disjuntas por `seq`; o `RwLock` garante que
// nenhum remap ocorra concorrentemente com acessos aos ponteiros mapeados.
unsafe impl Send for MappedJournalRegion {}
unsafe impl Sync for MappedJournalRegion {}

impl MappedJournalRegion {
    fn map_file(file: &File, capacity_entries: u64, prefilled_slots: u64) -> Result<Self, String> {
        let len = JOURNAL_HEADER_BYTES + (capacity_entries as usize) * JOURNAL_ENTRY_BYTES;
        // SAFETY: `file` é um descritor válido com tamanho >= `len`.
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(format!(
                "falha ao mapear journal mmap (MAP_SHARED): {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut slot_ready = Vec::with_capacity(capacity_entries as usize);
        for i in 0..capacity_entries {
            slot_ready.push(AtomicU8::new(u8::from(i < prefilled_slots)));
        }
        Ok(Self {
            ptr: ptr as *mut u8,
            len,
            capacity_entries,
            slot_ready,
        })
    }

    #[inline]
    fn write_header(&self, header: &[u8; JOURNAL_HEADER_BYTES]) {
        // SAFETY: `self.len >= JOURNAL_HEADER_BYTES`.
        unsafe {
            ptr::copy_nonoverlapping(header.as_ptr(), self.ptr, JOURNAL_HEADER_BYTES);
        }
    }

    #[inline]
    fn read_header(&self) -> [u8; JOURNAL_HEADER_BYTES] {
        let mut buf = [0u8; JOURNAL_HEADER_BYTES];
        // SAFETY: `self.len >= JOURNAL_HEADER_BYTES`.
        unsafe {
            ptr::copy_nonoverlapping(self.ptr, buf.as_mut_ptr(), JOURNAL_HEADER_BYTES);
        }
        buf
    }

    #[inline]
    fn write_slot_unchecked(&self, seq: u64, encoded: &[u8; JOURNAL_ENTRY_BYTES]) {
        let offset = JOURNAL_HEADER_BYTES + (seq as usize) * JOURNAL_ENTRY_BYTES;
        debug_assert!(offset + JOURNAL_ENTRY_BYTES <= self.len);
        // SAFETY: `seq < capacity_entries` garante que `[offset..offset+160)` está dentro
        // do mapeamento e cada `seq` é reservado exclusivamente por `AtomicU64::fetch_add`.
        unsafe {
            ptr::copy_nonoverlapping(encoded.as_ptr(), self.ptr.add(offset), JOURNAL_ENTRY_BYTES);
        }
        self.slot_ready[seq as usize].store(1, Ordering::Release);
    }

    #[inline]
    fn read_slot_unchecked(&self, seq: u64) -> [u8; JOURNAL_ENTRY_BYTES] {
        let offset = JOURNAL_HEADER_BYTES + (seq as usize) * JOURNAL_ENTRY_BYTES;
        debug_assert!(offset + JOURNAL_ENTRY_BYTES <= self.len);
        let mut buf = [0u8; JOURNAL_ENTRY_BYTES];
        // SAFETY: `seq < capacity_entries` garante limites válidos no mapeamento.
        unsafe {
            ptr::copy_nonoverlapping(self.ptr.add(offset), buf.as_mut_ptr(), JOURNAL_ENTRY_BYTES);
        }
        buf
    }

    fn remap(&mut self, file: &File, new_capacity: u64) -> Result<(), String> {
        let new_len = JOURNAL_HEADER_BYTES + (new_capacity as usize) * JOURNAL_ENTRY_BYTES;
        file.set_len(new_len as u64)
            .map_err(|e| format!("falha ao expandir arquivo do journal mmap: {e}"))?;
        let new_ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                new_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if new_ptr == libc::MAP_FAILED {
            return Err(format!(
                "falha ao remapear journal mmap após expansão: {}",
                std::io::Error::last_os_error()
            ));
        }
        unsafe {
            libc::munmap(self.ptr as *mut libc::c_void, self.len);
        }
        self.ptr = new_ptr as *mut u8;
        self.len = new_len;
        let old_cap = self.capacity_entries;
        self.capacity_entries = new_capacity;
        self.slot_ready.reserve((new_capacity - old_cap) as usize);
        for _ in old_cap..new_capacity {
            self.slot_ready.push(AtomicU8::new(0));
        }
        let header = encode_journal_header(new_capacity);
        self.write_header(&header);
        Ok(())
    }
}

impl Drop for MappedJournalRegion {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            // SAFETY: mapeado com `mmap` do tamanho exato `self.len`.
            unsafe {
                libc::munmap(self.ptr as *mut libc::c_void, self.len);
            }
        }
    }
}

struct BarrierShared {
    requested_seq: AtomicU64,
    synced_seq: AtomicU64,
    worker_sleeping: AtomicBool,
    waiting_callers: AtomicU32,
    shutdown: AtomicBool,
    failed: AtomicBool,
    last_error: Mutex<Option<String>>,
    worker_lock: Mutex<()>,
    worker_cv: Condvar,
    caller_lock: Mutex<()>,
    caller_cv: Condvar,
}

/// Journal binário lock-free sobre `mmap` (`MAP_SHARED`) com reserva `AtomicU64::fetch_add`
/// e worker dedicado `io_uring` (`IORING_OP_FSYNC | IORING_FSYNC_DATASYNC`) em lote (`AAE-2`, `AAE-3`).
pub struct UringMmapJournal {
    path: PathBuf,
    file: Arc<File>,
    mapping: Arc<RwLock<MappedJournalRegion>>,
    next_sequence: AtomicU64,
    healthy: Arc<AtomicBool>,
    barrier: Arc<BarrierShared>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl UringMmapJournal {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, String> {
        Self::open_with_capacity(path, DEFAULT_JOURNAL_CAPACITY_ENTRIES)
    }

    pub fn open_with_capacity(
        path: impl Into<PathBuf>,
        initial_capacity: u64,
    ) -> Result<Self, String> {
        let path = path.into();
        if path.as_os_str().is_empty() {
            return Err("caminho do journal mmap vazio".into());
        }
        let capacity = initial_capacity.max(64);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| format!("falha ao abrir journal mmap em {}: {e}", path.display()))?;

        let meta_len = file
            .metadata()
            .map_err(|e| format!("falha ao inspecionar metadados do journal mmap: {e}"))?
            .len();

        let (mapping, next_sequence) = if meta_len == 0 {
            let total_bytes =
                (JOURNAL_HEADER_BYTES as u64) + capacity * (JOURNAL_ENTRY_BYTES as u64);
            file.set_len(total_bytes)
                .map_err(|e| format!("falha ao pré-alocar journal mmap: {e}"))?;
            let mapped = MappedJournalRegion::map_file(&file, capacity, 0)?;
            let header = encode_journal_header(capacity);
            mapped.write_header(&header);
            file.sync_data()
                .map_err(|e| format!("falha no fdatasync inicial do journal mmap: {e}"))?;
            (mapped, 0u64)
        } else {
            if meta_len < JOURNAL_HEADER_BYTES as u64 {
                return Err("journal mmap truncado abaixo do tamanho do cabeçalho".into());
            }
            let min_cap =
                ((meta_len - JOURNAL_HEADER_BYTES as u64) / JOURNAL_ENTRY_BYTES as u64).max(1);
            let mapped_probe = MappedJournalRegion::map_file(&file, min_cap, 0)?;
            let header_buf = mapped_probe.read_header();
            let cap = decode_journal_header(&header_buf)?;
            let expected_min = (JOURNAL_HEADER_BYTES as u64) + cap * (JOURNAL_ENTRY_BYTES as u64);
            if meta_len < expected_min {
                return Err(format!(
                    "journal mmap truncado: tamanho {meta_len} menor que o esperado {expected_min}"
                ));
            }
            drop(mapped_probe);

            let mapped = MappedJournalRegion::map_file(&file, cap, 0)?;
            let mut seq = 0u64;
            while seq < cap {
                let slot_buf = mapped.read_slot_unchecked(seq);
                if slot_buf.iter().all(|&b| b == 0) {
                    break;
                }
                let _ = decode_journal_entry(seq, &slot_buf)?;
                mapped.slot_ready[seq as usize].store(1, Ordering::Release);
                seq += 1;
            }
            (mapped, seq)
        };

        let ring = UringFdatasyncRing::new(16)?;
        let file = Arc::new(file);
        let mapping = Arc::new(RwLock::new(mapping));
        let healthy = Arc::new(AtomicBool::new(true));
        let barrier = Arc::new(BarrierShared {
            requested_seq: AtomicU64::new(next_sequence),
            synced_seq: AtomicU64::new(next_sequence),
            worker_sleeping: AtomicBool::new(false),
            waiting_callers: AtomicU32::new(0),
            shutdown: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            last_error: Mutex::new(None),
            worker_lock: Mutex::new(()),
            worker_cv: Condvar::new(),
            caller_lock: Mutex::new(()),
            caller_cv: Condvar::new(),
        });

        let worker_file = Arc::clone(&file);
        let worker_mapping = Arc::clone(&mapping);
        let worker_healthy = Arc::clone(&healthy);
        let worker_barrier = Arc::clone(&barrier);

        let handle = thread::Builder::new()
            .name("arkhe-uring-journal".into())
            .spawn(move || {
                run_uring_barrier_worker(
                    ring,
                    worker_file,
                    worker_mapping,
                    worker_healthy,
                    worker_barrier,
                    next_sequence,
                );
            })
            .map_err(|e| format!("falha ao iniciar worker io_uring do journal mmap: {e}"))?;

        Ok(Self {
            path,
            file,
            mapping,
            next_sequence: AtomicU64::new(next_sequence),
            healthy,
            barrier,
            worker: Mutex::new(Some(handle)),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn write_entry_lock_free(&self, entry: &DurableNonceEntry) -> Result<u64, String> {
        if !self.healthy.load(Ordering::Acquire) || self.barrier.failed.load(Ordering::Acquire) {
            return Err("journal mmap indisponível".into());
        }

        let seq = self.next_sequence.fetch_add(1, Ordering::AcqRel);
        let encoded = encode_journal_entry(seq, entry);

        // Caminho rápido: read-lock compartilhado sem contenção exclusiva entre 16 threads.
        {
            let guard = self.mapping.read().map_err(|_| {
                self.healthy.store(false, Ordering::Release);
                "lock de leitura do journal mmap envenenado".to_owned()
            })?;
            if seq < guard.capacity_entries {
                guard.write_slot_unchecked(seq, &encoded);
                return Ok(seq);
            }
        }

        // Caminho frio: expansão pré-alocada do arquivo e remap.
        let mut guard = self.mapping.write().map_err(|_| {
            self.healthy.store(false, Ordering::Release);
            "lock de expansão do journal mmap envenenado".to_owned()
        })?;
        while seq >= guard.capacity_entries {
            let new_cap = guard.capacity_entries.saturating_add(16_384);
            if let Err(err) = guard.remap(&self.file, new_cap) {
                self.healthy.store(false, Ordering::Release);
                return Err(err);
            }
        }
        guard.write_slot_unchecked(seq, &encoded);
        Ok(seq)
    }

    fn wait_durable_barrier(&self, target_seq: u64) -> Result<(), String> {
        if self.barrier.synced_seq.load(Ordering::Acquire) >= target_seq {
            return Ok(());
        }
        let prev = self
            .barrier
            .requested_seq
            .fetch_max(target_seq, Ordering::AcqRel);
        if prev < target_seq && self.barrier.worker_sleeping.load(Ordering::Acquire) {
            let _guard = self.barrier.worker_lock.lock();
            self.barrier.worker_cv.notify_one();
        }

        // Spin curto para capturar fdatasync em /dev/shm (< 15 us) sem dormir em futex.
        for i in 0..4096u32 {
            if self.barrier.synced_seq.load(Ordering::Acquire) >= target_seq {
                return Ok(());
            }
            if self.barrier.failed.load(Ordering::Acquire) || !self.healthy.load(Ordering::Acquire)
            {
                return Err(self.read_barrier_error());
            }
            if i == 64 && self.barrier.worker_sleeping.load(Ordering::Acquire) {
                let _guard = self.barrier.worker_lock.lock();
                self.barrier.worker_cv.notify_one();
            }
            std::hint::spin_loop();
        }

        self.barrier.waiting_callers.fetch_add(1, Ordering::AcqRel);
        let wait_res = (|| -> Result<(), String> {
            let mut guard = self
                .barrier
                .caller_lock
                .lock()
                .map_err(|_| "lock de espera da barreira io_uring envenenado".to_owned())?;
            while self.barrier.synced_seq.load(Ordering::Acquire) < target_seq {
                if self.barrier.failed.load(Ordering::Acquire)
                    || !self.healthy.load(Ordering::Acquire)
                {
                    return Err(self.read_barrier_error());
                }
                if self.barrier.worker_sleeping.load(Ordering::Acquire) {
                    let _wg = self.barrier.worker_lock.lock();
                    self.barrier.worker_cv.notify_one();
                }
                guard =
                    self.barrier.caller_cv.wait(guard).map_err(|_| {
                        "condvar de espera da barreira io_uring envenenada".to_owned()
                    })?;
            }
            Ok(())
        })();
        self.barrier.waiting_callers.fetch_sub(1, Ordering::AcqRel);
        wait_res
    }

    fn read_barrier_error(&self) -> String {
        self.barrier
            .last_error
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(|| "barreira durável io_uring indisponível".to_owned())
    }

    fn collect_latest_entries(&self) -> Result<HashMap<[u8; 32], DurableNonceEntry>, String> {
        let total = self.next_sequence.load(Ordering::Acquire);
        let guard = self
            .mapping
            .read()
            .map_err(|_| "lock de leitura do journal mmap envenenado".to_owned())?;
        let limit = total.min(guard.capacity_entries);
        let mut entries = HashMap::new();
        for seq in 0..limit {
            if guard.slot_ready[seq as usize].load(Ordering::Acquire) == 0 {
                break;
            }
            let buf = guard.read_slot_unchecked(seq);
            if buf.iter().all(|&b| b == 0) {
                break;
            }
            let decoded = decode_journal_entry(seq, &buf)?;
            entries.insert(decoded.nonce.0, decoded);
        }
        Ok(entries)
    }
}

fn run_uring_barrier_worker(
    mut ring: UringFdatasyncRing,
    file: Arc<File>,
    mapping: Arc<RwLock<MappedJournalRegion>>,
    healthy: Arc<AtomicBool>,
    barrier: Arc<BarrierShared>,
    initial_synced: u64,
) {
    let mut synced = initial_synced;
    let target_fd = file.as_raw_fd();

    loop {
        let mut target = barrier.requested_seq.load(Ordering::Acquire);
        if target <= synced {
            // Spin breve para capturar rajadas concorrentes sem dormir em futex.
            let mut woke = false;
            for i in 0..2048u32 {
                if barrier.shutdown.load(Ordering::Acquire) {
                    return;
                }
                target = barrier.requested_seq.load(Ordering::Acquire);
                if target > synced {
                    woke = true;
                    break;
                }
                if i < 1024 {
                    std::hint::spin_loop();
                } else {
                    thread::yield_now();
                }
            }
            if !woke {
                let Ok(mut guard) = barrier.worker_lock.lock() else {
                    return;
                };
                barrier.worker_sleeping.store(true, Ordering::SeqCst);
                while barrier.requested_seq.load(Ordering::Acquire) <= synced {
                    if barrier.shutdown.load(Ordering::Acquire) {
                        barrier.worker_sleeping.store(false, Ordering::Release);
                        return;
                    }
                    let Ok(next_guard) = barrier.worker_cv.wait(guard) else {
                        barrier.worker_sleeping.store(false, Ordering::Release);
                        return;
                    };
                    guard = next_guard;
                }
                barrier.worker_sleeping.store(false, Ordering::Release);
                target = barrier.requested_seq.load(Ordering::Acquire);
            }
        }

        // Aguarda todas as escritas em slots contíguos [synced..target) completarem
        // sua cópia de 160 bytes + CRC32C antes de emitir a barreira `IORING_OP_FDATASYNC`.
        let mut ready_end = synced;
        loop {
            let latest_req = barrier.requested_seq.load(Ordering::Acquire);
            let batch_goal = latest_req.max(target);
            {
                let Ok(guard) = mapping.read() else {
                    healthy.store(false, Ordering::Release);
                    barrier.failed.store(true, Ordering::Release);
                    if let Ok(_cg) = barrier.caller_lock.lock() {
                        barrier.caller_cv.notify_all();
                    }
                    return;
                };
                while ready_end < batch_goal && ready_end < guard.capacity_entries {
                    if guard.slot_ready[ready_end as usize].load(Ordering::Acquire) != 0 {
                        ready_end += 1;
                    } else {
                        break;
                    }
                }
            }
            if ready_end >= target {
                break;
            }
            if barrier.shutdown.load(Ordering::Acquire) {
                return;
            }
            std::hint::spin_loop();
        }

        if let Err(err) = ring.fdatasync(target_fd) {
            if let Ok(mut e) = barrier.last_error.lock() {
                *e = Some(err);
            }
            healthy.store(false, Ordering::Release);
            barrier.failed.store(true, Ordering::Release);
            if let Ok(_cg) = barrier.caller_lock.lock() {
                barrier.caller_cv.notify_all();
            }
            return;
        }

        synced = ready_end;
        barrier.synced_seq.store(synced, Ordering::Release);
        if barrier.waiting_callers.load(Ordering::Acquire) > 0 {
            if let Ok(_cg) = barrier.caller_lock.lock() {
                barrier.caller_cv.notify_all();
            }
        }
    }
}

impl Drop for UringMmapJournal {
    fn drop(&mut self) {
        self.barrier.shutdown.store(true, Ordering::Release);
        if let Ok(_g) = self.barrier.worker_lock.lock() {
            self.barrier.worker_cv.notify_all();
        }
        if let Ok(mut w) = self.worker.lock() {
            if let Some(handle) = w.take() {
                let _ = handle.join();
            }
        }
    }
}

impl DurableNonceJournal for UringMmapJournal {
    fn health_check(&self) -> Result<(), (BlockedCode, String)> {
        if !self.healthy.load(Ordering::Acquire) || self.barrier.failed.load(Ordering::Acquire) {
            return Err((
                BlockedCode::BlockedDependencyUnavailable,
                "journal mmap io_uring indisponível ou corrompido".into(),
            ));
        }
        Ok(())
    }

    fn reserve_uncertain(&self, entry: &DurableNonceEntry) -> Result<(), String> {
        let mut uncertain = *entry;
        uncertain.state = NonceRecordState::Uncertain;
        let seq = self.write_entry_lock_free(&uncertain)?;
        self.wait_durable_barrier(seq + 1)
    }

    fn mark_completed(&self, entry: &DurableNonceEntry) -> Result<(), String> {
        let mut completed = *entry;
        completed.state = NonceRecordState::Completed;
        // UNCERTAIN já passou pela barreira durável io_uring pré-despacho;
        // em crash antes do flush de COMPLETED, a recuperação preserva UNCERTAIN fail-closed.
        let _ = self.write_entry_lock_free(&completed)?;
        Ok(())
    }

    fn replay_entries(&self) -> Result<Vec<DurableNonceEntry>, String> {
        Ok(self.collect_latest_entries()?.into_values().collect())
    }

    fn list_uncertain(&self) -> Result<Vec<UncertainActionRecord>, String> {
        Ok(self
            .collect_latest_entries()?
            .into_values()
            .filter(|e| e.state == NonceRecordState::Uncertain)
            .map(|e| UncertainActionRecord {
                nonce: e.nonce,
                proposal_hash: e.proposal_hash,
                state_hash: e.state_hash,
                context_id: e.context_id,
                consumed_at_ns: e.consumed_at_ns,
            })
            .collect())
    }

    fn sync_all(&self) -> Result<(), String> {
        if !self.healthy.load(Ordering::Acquire) || self.barrier.failed.load(Ordering::Acquire) {
            return Err("journal mmap indisponível".into());
        }
        let target = self.next_sequence.load(Ordering::Acquire);
        self.wait_durable_barrier(target)
    }

    fn abort_handle(&self) {
        self.healthy.store(false, Ordering::Release);
        self.barrier.failed.store(true, Ordering::Release);
        if let Ok(_cg) = self.barrier.caller_lock.lock() {
            self.barrier.caller_cv.notify_all();
        }
    }
}

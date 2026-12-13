//! Anel circular SPSC (single-producer, single-consumer) lock-free sobre arquivo POSIX
//! mapeado em memória (`mmap`) com isolamento estrito de `unsafe` e permissões `0o600`.

use crate::envelope::{ActuatorCommandEnvelope, EnvelopeError, ENVELOPE_SIZE, PROTOCOL_VERSION};
use std::fs::{File, OpenOptions};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use thiserror::Error;

/// Número mágico do cabeçalho da região de memória compartilhada ("ARSH").
pub const SHM_RING_MAGIC: u32 = 0x4152_5348;

/// Capacidade padrão do anel SPSC (potência de dois).
pub const DEFAULT_RING_CAPACITY: u32 = 256;

/// Stride de cada slot no anel (alinhado a 64 bytes para evitar false sharing).
pub const SLOT_STRIDE: usize = 256;

const _: () = assert!(SLOT_STRIDE >= ENVELOPE_SIZE);
const _: () = assert!(SLOT_STRIDE.is_multiple_of(64));

/// Erros de criação, abertura ou operação no anel SHM.
#[derive(Debug, Error)]
pub enum ShmRingError {
    #[error("capacidade do anel SHM deve ser potência de dois >= 2, recebido {0}")]
    InvalidCapacity(u32),
    #[error("falha de I/O ao abrir/criar arquivo SHM {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("permissões inseguras no arquivo SHM {path}: modo 0o{mode:03o} (esperado 0o600)")]
    InsecurePermissions { path: PathBuf, mode: u32 },
    #[error(
        "proprietário inválido no arquivo SHM {path}: uid={found_uid}, esperado={expected_uid}"
    )]
    UnexpectedOwner {
        path: PathBuf,
        found_uid: u32,
        expected_uid: u32,
    },
    #[error("falha em mmap da região SHM {path}: {source}")]
    MmapFailed {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("cabeçalho SHM inválido ou incompatível: {0}")]
    InvalidHeader(String),
    #[error("anel SHM cheio; comando descartado em modo fail-closed")]
    Full,
    #[error("envelope corrompido no anel SHM: {0}")]
    CorruptEnvelope(#[from] EnvelopeError),
}

/// Cabeçalho cache-line-aligned do anel SPSC (192 bytes = 3 linhas de cache de 64 bytes).
#[repr(C, align(64))]
struct ShmRingHeader {
    // Cache line 0: metadados estáticos + PIDs + heartbeat lock-free
    magic: u32,
    version: u16,
    reserved: u16,
    capacity: u32,
    slot_size: u32,
    producer_pid: AtomicU32,
    consumer_pid: AtomicU32,
    producer_heartbeat_ns: AtomicU64,
    _pad0: [u8; 32],

    // Cache line 1: índice de escrita (modificado exclusivamente pelo produtor)
    head: AtomicU64,
    _pad1: [u8; 56],

    // Cache line 2: índice de leitura (modificado exclusivamente pelo consumidor)
    tail: AtomicU64,
    _pad2: [u8; 56],
}

const HEADER_SIZE: usize = core::mem::size_of::<ShmRingHeader>();
const _: () = assert!(HEADER_SIZE == 192);

/// Região mapeada em memória compartilhada subjacente ao anel SPSC.
pub struct ShmActuatorRing {
    ptr: NonNull<u8>,
    mapped_len: usize,
    capacity: u32,
    path: PathBuf,
    unlink_on_drop: bool,
    _file: File,
}

// SAFETY: O acesso concorrente ao buffer mapeado é sincronizado exclusivamente pelas
// operações atômicas Acquire/Release em `head`/`tail` seguindo disciplina SPSC.
unsafe impl Send for ShmActuatorRing {}
unsafe impl Sync for ShmActuatorRing {}

impl ShmActuatorRing {
    fn total_bytes(capacity: u32) -> usize {
        HEADER_SIZE + (capacity as usize) * SLOT_STRIDE
    }

    fn header(&self) -> &ShmRingHeader {
        // SAFETY: `self.ptr` é alinhado a página (>= 4096 >= 64) e aponta para um
        // `ShmRingHeader` válido inicializado durante `create` ou validado em `open`.
        unsafe { &*(self.ptr.as_ptr() as *const ShmRingHeader) }
    }

    fn slot_ptr(&self, slot_idx: usize) -> *mut u8 {
        let offset = HEADER_SIZE + slot_idx * SLOT_STRIDE;
        // SAFETY: `slot_idx < self.capacity`, logo `offset + ENVELOPE_SIZE <= self.mapped_len`.
        unsafe { self.ptr.as_ptr().add(offset) }
    }

    /// Caminho do arquivo POSIX de memória compartilhada.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Capacidade total de slots do anel.
    pub fn capacity(&self) -> u32 {
        self.capacity
    }

    /// Número aproximado de envelopes pendentes no anel.
    pub fn len(&self) -> usize {
        let head = self.header().head.load(Ordering::Acquire);
        let tail = self.header().tail.load(Ordering::Acquire);
        head.saturating_sub(tail) as usize
    }

    /// Retorna `true` se o anel não contém envelopes pendentes.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Registra timestamp monotônico de heartbeat do produtor sem bloqueio.
    pub fn record_producer_heartbeat_ns(&self, now_ns: u64) {
        self.header()
            .producer_heartbeat_ns
            .store(now_ns, Ordering::Release);
    }

    /// Lê o último timestamp de heartbeat gravado pelo produtor.
    pub fn producer_heartbeat_ns(&self) -> u64 {
        self.header().producer_heartbeat_ns.load(Ordering::Acquire)
    }

    /// Cria e inicializa um novo arquivo SHM com permissões estritas `0o600`.
    pub fn create(path: impl AsRef<Path>, capacity: u32) -> Result<Self, ShmRingError> {
        if capacity < 2 || !capacity.is_power_of_two() {
            return Err(ShmRingError::InvalidCapacity(capacity));
        }
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|source| ShmRingError::Io {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
        }
        if path.exists() {
            let _ = std::fs::remove_file(&path);
        }

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|source| ShmRingError::Io {
                path: path.clone(),
                source,
            })?;

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).map_err(
            |source| ShmRingError::Io {
                path: path.clone(),
                source,
            },
        )?;

        let total_len = Self::total_bytes(capacity);
        file.set_len(total_len as u64)
            .map_err(|source| ShmRingError::Io {
                path: path.clone(),
                source,
            })?;

        let ptr = map_file_rw(&file, total_len, &path)?;

        // SAFETY: `ptr` aponta para `total_len` bytes recém-alocados e zerados pelo SO.
        unsafe {
            let hdr = ptr.as_ptr() as *mut ShmRingHeader;
            (*hdr).magic = SHM_RING_MAGIC;
            (*hdr).version = PROTOCOL_VERSION;
            (*hdr).reserved = 0;
            (*hdr).capacity = capacity;
            (*hdr).slot_size = ENVELOPE_SIZE as u32;
            (*hdr).producer_pid.store(0, Ordering::Relaxed);
            (*hdr)
                .consumer_pid
                .store(std::process::id(), Ordering::Release);
            (*hdr).producer_heartbeat_ns.store(0, Ordering::Release);
            (*hdr).head.store(0, Ordering::Release);
            (*hdr).tail.store(0, Ordering::Release);
        }

        Ok(Self {
            ptr,
            mapped_len: total_len,
            capacity,
            path,
            unlink_on_drop: true,
            _file: file,
        })
    }

    /// Abre um arquivo SHM existente verificando permissões `0o600`, proprietário e cabeçalho.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ShmRingError> {
        let path = path.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|source| ShmRingError::Io {
                path: path.clone(),
                source,
            })?;

        verify_strict_file_security(&file, &path)?;

        let metadata = file.metadata().map_err(|source| ShmRingError::Io {
            path: path.clone(),
            source,
        })?;
        let file_len = metadata.len() as usize;
        if file_len < HEADER_SIZE {
            return Err(ShmRingError::InvalidHeader(format!(
                "arquivo SHM menor que o cabeçalho ({file_len} < {HEADER_SIZE})"
            )));
        }

        let ptr = map_file_rw(&file, file_len, &path)?;

        // SAFETY: `file_len >= HEADER_SIZE` e o mapeamento foi bem-sucedido.
        let (magic, version, capacity, slot_size) = unsafe {
            let hdr = &*(ptr.as_ptr() as *const ShmRingHeader);
            (hdr.magic, hdr.version, hdr.capacity, hdr.slot_size)
        };

        if magic != SHM_RING_MAGIC {
            // SAFETY: desfazemos o mapeamento antes de retornar erro.
            unsafe {
                libc::munmap(ptr.as_ptr() as *mut libc::c_void, file_len);
            }
            return Err(ShmRingError::InvalidHeader(format!(
                "magic inválido 0x{magic:08x}"
            )));
        }
        if version != PROTOCOL_VERSION {
            unsafe {
                libc::munmap(ptr.as_ptr() as *mut libc::c_void, file_len);
            }
            return Err(ShmRingError::InvalidHeader(format!(
                "versão incompatível {version} != {PROTOCOL_VERSION}"
            )));
        }
        if capacity < 2 || !capacity.is_power_of_two() || slot_size as usize != ENVELOPE_SIZE {
            unsafe {
                libc::munmap(ptr.as_ptr() as *mut libc::c_void, file_len);
            }
            return Err(ShmRingError::InvalidHeader(format!(
                "capacidade ({capacity}) ou slot_size ({slot_size}) inválidos"
            )));
        }
        let expected_len = Self::total_bytes(capacity);
        if file_len < expected_len {
            unsafe {
                libc::munmap(ptr.as_ptr() as *mut libc::c_void, file_len);
            }
            return Err(ShmRingError::InvalidHeader(format!(
                "tamanho do arquivo SHM insuficiente ({file_len} < {expected_len})"
            )));
        }

        // Registra o PID do produtor.
        unsafe {
            let hdr = &*(ptr.as_ptr() as *const ShmRingHeader);
            hdr.producer_pid
                .store(std::process::id(), Ordering::Release);
        }

        Ok(Self {
            ptr,
            mapped_len: file_len,
            capacity,
            path,
            unlink_on_drop: false,
            _file: file,
        })
    }

    /// Insere um envelope no anel SPSC sem bloqueio e sem alocação no heap.
    pub fn try_push(&self, envelope: &ActuatorCommandEnvelope) -> Result<(), ShmRingError> {
        let hdr = self.header();
        let head = hdr.head.load(Ordering::Relaxed);
        let tail = hdr.tail.load(Ordering::Acquire);
        if head.wrapping_sub(tail) >= self.capacity as u64 {
            return Err(ShmRingError::Full);
        }
        let slot_idx = (head as usize) & ((self.capacity as usize) - 1);
        let bytes = envelope.to_bytes();
        let dst = self.slot_ptr(slot_idx);
        // SAFETY: `head - tail < capacity` garante que o consumidor não lê este slot até
        // `head` ser publicado com `Ordering::Release`.
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, ENVELOPE_SIZE);
        }
        hdr.head.store(head.wrapping_add(1), Ordering::Release);
        Ok(())
    }

    /// Remove um envelope do anel SPSC sem bloqueio e sem alocação no heap.
    pub fn try_pop(&self) -> Result<Option<ActuatorCommandEnvelope>, ShmRingError> {
        let hdr = self.header();
        let tail = hdr.tail.load(Ordering::Relaxed);
        let head = hdr.head.load(Ordering::Acquire);
        if tail == head {
            return Ok(None);
        }
        let slot_idx = (tail as usize) & ((self.capacity as usize) - 1);
        let src = self.slot_ptr(slot_idx);
        let mut bytes = [0u8; ENVELOPE_SIZE];
        // SAFETY: `tail != head` (lido com Acquire) garante visibilidade da escrita do produtor.
        unsafe {
            core::ptr::copy_nonoverlapping(src, bytes.as_mut_ptr(), ENVELOPE_SIZE);
        }
        hdr.tail.store(tail.wrapping_add(1), Ordering::Release);
        let envelope = ActuatorCommandEnvelope::from_bytes(&bytes)?;
        Ok(Some(envelope))
    }

    /// Drena até `out.len()` envelopes para um buffer pré-alocado (zero alocação no laço RT).
    /// Envelopes com cabeçalho corrompido são contados em `corrupt_count` e não entram em `out`.
    pub fn drain_into(&self, out: &mut [ActuatorCommandEnvelope]) -> (usize, usize) {
        let mut count = 0usize;
        let mut corrupt = 0usize;
        while count < out.len() {
            match self.try_pop() {
                Ok(Some(env)) => {
                    out[count] = env;
                    count += 1;
                }
                Ok(None) => break,
                Err(_) => {
                    corrupt += 1;
                }
            }
        }
        (count, corrupt)
    }
}

impl Drop for ShmActuatorRing {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` e `self.mapped_len` foram obtidos de uma chamada `mmap` bem-sucedida.
        unsafe {
            libc::munmap(self.ptr.as_ptr() as *mut libc::c_void, self.mapped_len);
        }
        if self.unlink_on_drop {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Extremidade produtora do anel SHM (utilizada por `ShmSafetyPlaneDispatcher` em `arkhe-kernel`).
pub struct ShmRingProducer {
    ring: ShmActuatorRing,
}

impl ShmRingProducer {
    /// Abre a região SHM criada pelo `arkhe-safety-daemon` após handshake `SO_PEERCRED`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ShmRingError> {
        Ok(Self {
            ring: ShmActuatorRing::open(path)?,
        })
    }

    pub fn try_push(&self, envelope: &ActuatorCommandEnvelope) -> Result<(), ShmRingError> {
        self.ring.try_push(envelope)
    }

    pub fn record_heartbeat_ns(&self, now_ns: u64) {
        self.ring.record_producer_heartbeat_ns(now_ns);
    }

    pub fn capacity(&self) -> u32 {
        self.ring.capacity()
    }

    pub fn len(&self) -> usize {
        self.ring.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ring.is_empty()
    }

    pub fn path(&self) -> &Path {
        self.ring.path()
    }
}

/// Extremidade consumidora do anel SHM (exclusiva do `arkhe-safety-daemon`).
pub struct ShmRingConsumer {
    ring: ShmActuatorRing,
}

impl ShmRingConsumer {
    /// Cria e inicializa o anel SHM com permissões estritas `0o600`.
    pub fn create(path: impl AsRef<Path>, capacity: u32) -> Result<Self, ShmRingError> {
        Ok(Self {
            ring: ShmActuatorRing::create(path, capacity)?,
        })
    }

    pub fn try_pop(&self) -> Result<Option<ActuatorCommandEnvelope>, ShmRingError> {
        self.ring.try_pop()
    }

    pub fn drain_into(&self, out: &mut [ActuatorCommandEnvelope]) -> (usize, usize) {
        self.ring.drain_into(out)
    }

    pub fn producer_heartbeat_ns(&self) -> u64 {
        self.ring.producer_heartbeat_ns()
    }

    pub fn capacity(&self) -> u32 {
        self.ring.capacity()
    }

    pub fn len(&self) -> usize {
        self.ring.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ring.is_empty()
    }

    pub fn path(&self) -> &Path {
        self.ring.path()
    }
}

fn map_file_rw(file: &File, len: usize, path: &Path) -> Result<NonNull<u8>, ShmRingError> {
    // SAFETY: `file.as_raw_fd()` é um descritor válido aberto em leitura/escrita e `len > 0`.
    let raw = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            file.as_raw_fd(),
            0,
        )
    };
    if raw == libc::MAP_FAILED {
        return Err(ShmRingError::MmapFailed {
            path: path.to_path_buf(),
            source: std::io::Error::last_os_error(),
        });
    }
    NonNull::new(raw as *mut u8).ok_or_else(|| ShmRingError::MmapFailed {
        path: path.to_path_buf(),
        source: std::io::Error::other("mmap retornou ponteiro nulo"),
    })
}

fn verify_strict_file_security(file: &File, path: &Path) -> Result<(), ShmRingError> {
    // SAFETY: `fstat` opera sobre o descritor aberto e `stat` é inicializado por `fstat`.
    let mut st: libc::stat = unsafe { core::mem::zeroed() };
    let rc = unsafe { libc::fstat(file.as_raw_fd(), &mut st) };
    if rc != 0 {
        return Err(ShmRingError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::last_os_error(),
        });
    }
    let perm = (st.st_mode as u32) & 0o777;
    if (perm & 0o077) != 0 {
        return Err(ShmRingError::InsecurePermissions {
            path: path.to_path_buf(),
            mode: perm,
        });
    }
    let expected_uid = unsafe { libc::geteuid() };
    if st.st_uid != expected_uid && expected_uid != 0 {
        return Err(ShmRingError::UnexpectedOwner {
            path: path.to_path_buf(),
            found_uid: st.st_uid,
            expected_uid,
        });
    }
    Ok(())
}

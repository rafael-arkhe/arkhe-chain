//! Adaptador fino POSIX/Linux isolado para `arkhe-perception`.
//!
//! Encapsula chamadas `unsafe` de sistema operacional (`shm_open`, `ftruncate`, `mmap`,
//! `munmap`, `shm_unlink`, `poll`, `prctl` e `clock_nanosleep`) fora do núcleo `arkhe-perception`,
//! preservando `#![forbid(unsafe_code)]` no crate principal.

#[cfg(unix)]
mod unix_impl {
    use std::ffi::CString;
    use std::io::{self, Read};
    use std::os::unix::io::AsRawFd;
    use std::process::ChildStdout;
    use std::ptr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    static SHM_COUNTER: AtomicU64 = AtomicU64::new(1);

    /// Região de memória compartilhada POSIX (`mmap`) com limpeza determinística em `Drop`.
    pub struct PosixShmRegion {
        name: String,
        c_name: CString,
        fd: libc::c_int,
        ptr: *mut libc::c_void,
        len: usize,
    }

    // SAFETY: O proprietário detém acesso exclusivo à região mapeada (tipicamente sob `Mutex`),
    // e as operações `write_at`/`read_at` verificam limites antes de acessar a fatia.
    unsafe impl Send for PosixShmRegion {}

    impl PosixShmRegion {
        /// Cria e mapeia uma nova região POSIX em `/dev/shm` com nome único.
        pub fn create(prefix: &str, len: usize) -> io::Result<Self> {
            if len == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "tamanho da região shm deve ser maior que zero",
                ));
            }
            let pid = std::process::id();
            let seq = SHM_COUNTER.fetch_add(1, Ordering::Relaxed);
            let sanitized: String = prefix
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .collect();
            let name = format!("/arkhe_{sanitized}_{pid}_{seq}");
            let c_name = CString::new(name.as_str()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "nome shm contém byte NUL")
            })?;

            // SAFETY: `c_name` é CString válido; flags e modo são constantes POSIX válidas.
            let fd = unsafe {
                libc::shm_open(
                    c_name.as_ptr(),
                    libc::O_CREAT | libc::O_EXCL | libc::O_RDWR,
                    0o600,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }

            // SAFETY: `fd` é descritor válido aberto acima.
            let trunc_rc = unsafe { libc::ftruncate(fd, len as libc::off_t) };
            if trunc_rc != 0 {
                let err = io::Error::last_os_error();
                // SAFETY: limpeza determinística em erro parcial.
                unsafe {
                    libc::close(fd);
                    libc::shm_unlink(c_name.as_ptr());
                }
                return Err(err);
            }

            // SAFETY: `fd` válido com tamanho `len`; mapeamento compartilhado leitura/escrita.
            let ptr = unsafe {
                libc::mmap(
                    ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    fd,
                    0,
                )
            };
            if ptr == libc::MAP_FAILED {
                let err = io::Error::last_os_error();
                // SAFETY: limpeza determinística em falha de `mmap`.
                unsafe {
                    libc::close(fd);
                    libc::shm_unlink(c_name.as_ptr());
                }
                return Err(err);
            }

            Ok(Self {
                name,
                c_name,
                fd,
                ptr,
                len,
            })
        }

        /// Nome POSIX da região (ex.: `/arkhe_vis_1234_1`).
        pub fn name(&self) -> &str {
            &self.name
        }

        /// Caminho esperado em `/dev/shm` no Linux.
        pub fn dev_shm_path(&self) -> std::path::PathBuf {
            let trimmed = self.name.trim_start_matches('/');
            std::path::PathBuf::from("/dev/shm").join(trimmed)
        }

        /// Tamanho total mapeado em bytes.
        pub fn len(&self) -> usize {
            self.len
        }

        /// Indica se a região tem tamanho zero.
        pub fn is_empty(&self) -> bool {
            self.len == 0
        }

        /// Escreve bytes em `offset` verificando limites de memória.
        pub fn write_at(&mut self, offset: usize, data: &[u8]) -> io::Result<()> {
            let end = offset.checked_add(data.len()).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "overflow de offset shm")
            })?;
            if end > self.len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "escrita excede capacidade da região shm",
                ));
            }
            // SAFETY: região mapeada com `PROT_WRITE`, acesso exclusivo via `&mut self`
            // e intervalo `[offset..end]` validado contra `self.len`.
            unsafe {
                let dst = (self.ptr as *mut u8).add(offset);
                ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len());
            }
            Ok(())
        }

        /// Lê bytes a partir de `offset` verificando limites de memória.
        pub fn read_at(&self, offset: usize, out: &mut [u8]) -> io::Result<()> {
            let end = offset.checked_add(out.len()).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "overflow de offset shm")
            })?;
            if end > self.len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "leitura excede capacidade da região shm",
                ));
            }
            // SAFETY: região mapeada com `PROT_READ` e intervalo validado contra `self.len`.
            unsafe {
                let src = (self.ptr as *const u8).add(offset);
                ptr::copy_nonoverlapping(src, out.as_mut_ptr(), out.len());
            }
            Ok(())
        }
    }

    impl Drop for PosixShmRegion {
        fn drop(&mut self) {
            // SAFETY: libera mapeamento, fecha descritor e remove entrada de `/dev/shm`.
            unsafe {
                if !self.ptr.is_null() && self.ptr != libc::MAP_FAILED {
                    libc::munmap(self.ptr, self.len);
                }
                if self.fd >= 0 {
                    libc::close(self.fd);
                }
                libc::shm_unlink(self.c_name.as_ptr());
            }
        }
    }

    /// Lê exatamente `buf.len()` bytes de `stdout` do worker aplicando timeout via `poll`.
    pub fn read_exact_with_timeout(
        stdout: &mut ChildStdout,
        buf: &mut [u8],
        timeout_ms: u64,
    ) -> io::Result<()> {
        let fd = stdout.as_raw_fd();
        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1));
        let mut read_total = 0usize;

        while read_total < buf.len() {
            let now = Instant::now();
            if now >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("timeout de {timeout_ms} ms aguardando resposta IPC do worker GPU"),
                ));
            }
            let remaining_ms = deadline
                .saturating_duration_since(now)
                .as_millis()
                .clamp(1, i32::MAX as u128) as libc::c_int;

            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `pfd` aponta para estrutura válida de 1 elemento; `fd` pertence a `stdout`.
            let rc = unsafe { libc::poll(&mut pfd, 1, remaining_ms) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if rc == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("timeout de {timeout_ms} ms aguardando resposta IPC do worker GPU"),
                ));
            }
            if (pfd.revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "erro de descritor no pipe IPC do worker GPU",
                ));
            }

            let n = stdout.read(&mut buf[read_total..])?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "worker GPU encerrou o canal stdout antes de completar a resposta binária",
                ));
            }
            read_total += n;
        }
        Ok(())
    }

    /// Configura o `timer_slack` da thread atual para o mínimo suportado no Linux
    /// (`prctl(PR_SET_TIMERSLACK, 1)`), reduzindo o coalescimento de timers em kernels não-RT.
    ///
    /// Retorna `true` se o kernel aceitou a configuração, ou `false` em caso de falha ou
    /// em plataformas sem suporte.
    pub fn configure_low_timer_slack() -> bool {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: `PR_SET_TIMERSLACK` aceita um valor em nanossegundos (`c_ulong`);
            // `1` é o menor valor aceito pelo kernel (`0` restauraria o padrão da thread).
            let rc = unsafe { libc::prctl(libc::PR_SET_TIMERSLACK, 1 as libc::c_ulong, 0, 0, 0) };
            rc == 0
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    /// Dorme por `duration_ns` usando `clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME)` no Linux.
    pub fn sleep_monotonic_nanos(duration_ns: u64) {
        if duration_ns == 0 {
            return;
        }
        #[cfg(target_os = "linux")]
        {
            let mut ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: `ts` é um `timespec` válido na pilha.
            let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
            if rc == 0 {
                let total_nsec = (ts.tv_nsec as u64).saturating_add(duration_ns);
                ts.tv_sec = ts.tv_sec.saturating_add((total_nsec / 1_000_000_000) as _);
                ts.tv_nsec = (total_nsec % 1_000_000_000) as _;
                loop {
                    // SAFETY: `ts` contém instante absoluto válido em `CLOCK_MONOTONIC`.
                    let sleep_rc = unsafe {
                        libc::clock_nanosleep(
                            libc::CLOCK_MONOTONIC,
                            libc::TIMER_ABSTIME,
                            &ts,
                            ptr::null_mut(),
                        )
                    };
                    if sleep_rc != libc::EINTR {
                        break;
                    }
                }
                return;
            }
        }
        std::thread::sleep(Duration::from_nanos(duration_ns));
    }

    /// Abre um arquivo local somente leitura com `O_NOFOLLOW | O_CLOEXEC` (fail-closed contra symlinks e vazamento de descritores).
    pub fn open_readonly_nofollow_cloexec(path: &std::path::Path) -> io::Result<std::fs::File> {
        use std::os::unix::fs::OpenOptionsExt;

        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
    }
}

#[cfg(unix)]
pub use unix_impl::{
    configure_low_timer_slack, open_readonly_nofollow_cloexec, read_exact_with_timeout,
    sleep_monotonic_nanos, PosixShmRegion,
};

#[cfg(not(unix))]
mod fallback_impl {
    use std::io;
    #[cfg(not(target_arch = "wasm32"))]
    use std::process::ChildStdout;

    /// Fallback em memória para alvos não-Unix (sem `/dev/shm`).
    pub struct PosixShmRegion {
        name: String,
        buf: Vec<u8>,
    }

    impl PosixShmRegion {
        pub fn create(prefix: &str, len: usize) -> io::Result<Self> {
            if len == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "tamanho da região shm deve ser maior que zero",
                ));
            }
            Ok(Self {
                name: format!("/arkhe_{prefix}_fallback"),
                buf: vec![0u8; len],
            })
        }

        pub fn name(&self) -> &str {
            &self.name
        }

        pub fn dev_shm_path(&self) -> std::path::PathBuf {
            std::path::PathBuf::from(&self.name)
        }

        pub fn len(&self) -> usize {
            self.buf.len()
        }

        pub fn is_empty(&self) -> bool {
            self.buf.is_empty()
        }

        pub fn write_at(&mut self, offset: usize, data: &[u8]) -> io::Result<()> {
            let end = offset.checked_add(data.len()).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "overflow de offset shm")
            })?;
            if end > self.buf.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "escrita excede capacidade da região shm",
                ));
            }
            self.buf[offset..end].copy_from_slice(data);
            Ok(())
        }

        pub fn read_at(&self, offset: usize, out: &mut [u8]) -> io::Result<()> {
            let end = offset.checked_add(out.len()).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "overflow de offset shm")
            })?;
            if end > self.buf.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "leitura excede capacidade da região shm",
                ));
            }
            out.copy_from_slice(&self.buf[offset..end]);
            Ok(())
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn read_exact_with_timeout(
        stdout: &mut ChildStdout,
        buf: &mut [u8],
        _timeout_ms: u64,
    ) -> io::Result<()> {
        use std::io::Read;
        stdout.read_exact(buf)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn open_readonly_nofollow_cloexec(path: &std::path::Path) -> io::Result<std::fs::File> {
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "symlink rejeitado em modo fail-closed",
            ));
        }
        std::fs::File::open(path)
    }

    pub fn configure_low_timer_slack() -> bool {
        false
    }

    pub fn sleep_monotonic_nanos(duration_ns: u64) {
        #[cfg(not(target_arch = "wasm32"))]
        if duration_ns > 0 {
            std::thread::sleep(std::time::Duration::from_nanos(duration_ns));
        }
        let _ = duration_ns;
    }
}

#[cfg(not(unix))]
pub use fallback_impl::{configure_low_timer_slack, sleep_monotonic_nanos, PosixShmRegion};
#[cfg(all(not(unix), not(target_arch = "wasm32")))]
pub use fallback_impl::{open_readonly_nofollow_cloexec, read_exact_with_timeout};

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn shm_region_escreve_le_e_remove_em_drop() {
        let path = {
            let mut region = PosixShmRegion::create("unit_test", 4096).expect("criar shm");
            let shm_path = region.dev_shm_path();
            assert!(
                shm_path.exists(),
                "arquivo /dev/shm deve existir enquanto ativo"
            );
            region.write_at(16, b"ARKV1234").expect("escrever shm");
            let mut out = [0u8; 8];
            region.read_at(16, &mut out).expect("ler shm");
            assert_eq!(&out, b"ARKV1234");
            shm_path
        };
        assert!(
            !path.exists(),
            "Drop de PosixShmRegion deve remover determinísticamente o descritor em /dev/shm"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn configure_low_timer_slack_reduz_para_um_nanossegundo_no_linux() {
        let ok = configure_low_timer_slack();
        assert!(ok, "prctl(PR_SET_TIMERSLACK, 1) deve suceder no Linux");
        // SAFETY: `PR_GET_TIMERSLACK` não recebe ponteiros e retorna o valor atual em ns.
        let current = unsafe { libc::prctl(libc::PR_GET_TIMERSLACK, 0, 0, 0, 0) };
        assert_eq!(
            current, 1,
            "timer_slack da thread deve ser reduzido para 1 ns (obtido: {current})"
        );
    }
}

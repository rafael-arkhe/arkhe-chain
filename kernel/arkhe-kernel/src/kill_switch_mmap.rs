//! Submódulo isolado e auditado de mapeamento compartilhado zero-syscall (`mmap`)
//! para a página de 64 bytes do kill switch global (`Gate0`).
//!
//! Este é o único módulo de `arkhe-kernel` com `#[allow(unsafe_code)]`; todo o restante
//! do crate mantém `#![deny(unsafe_code)]`.
//!
//! # Invariantes de Segurança (`SAFETY`)
//! - O descritor de arquivo é validado com `metadata().len() >= KS_SHM_PAGE_BYTES` antes
//!   de chamar `mmap(NULL, 64, PROT_READ, MAP_SHARED, fd, 0)`.
//! - O ponteiro mapeado tem alinhamento de página do sistema operacional (`>= 4096` bytes),
//!   estritamente superior a `align_of::<AtomicU64>() == 8`.
//! - Todas as leituras em espaço de usuário usam `AtomicU64::load(Ordering::Acquire)` sobre
//!   as 8 palavras alinhadas de 64 bits da cache line, evitando data races mesmo sob escrita
//!   concorrente cross-process via `pwrite`/`write`.
//! - `munmap` é invocado exatamente uma vez no `Drop` com o ponteiro e o tamanho originais.

#![allow(unsafe_code)]

use crate::kill_switch_shm::{
    KillSwitchPageReader, KS_SHM_PACKED_OFFSET, KS_SHM_PAGE_BYTES, KS_SHM_PAGE_WORDS,
};
use std::fs::File;
use std::io;
#[cfg(unix)]
use std::ptr::NonNull;
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
const PACKED_WORD_INDEX: usize = KS_SHM_PACKED_OFFSET / 8;

/// Página compartilhada de 64 bytes mapeada em modo somente-leitura (`PROT_READ | MAP_SHARED`).
#[cfg(unix)]
pub(crate) struct MappedKillSwitchPage {
    ptr: NonNull<AtomicU64>,
}

// SAFETY: O mapeamento é estritamente somente-leitura (`PROT_READ`), acessado apenas via
// `AtomicU64::load(Ordering::Acquire)` em 8 palavras alinhadas e desmapeado exclusivamente
// no `Drop` (`&mut self`).
#[cfg(unix)]
unsafe impl Send for MappedKillSwitchPage {}
#[cfg(unix)]
unsafe impl Sync for MappedKillSwitchPage {}

#[cfg(unix)]
impl MappedKillSwitchPage {
    /// Mapeia os 64 bytes iniciais de `file` em memória compartilhada somente-leitura.
    ///
    /// Falha fechado com `Err` se o arquivo tiver menos de 64 bytes ou se `mmap` falhar.
    pub(crate) fn map_readonly(file: &File) -> io::Result<Self> {
        use std::os::unix::io::AsRawFd;

        let len = file.metadata()?.len();
        if len < KS_SHM_PAGE_BYTES as u64 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "página compartilhada do kill switch truncada (< 64 bytes)",
            ));
        }

        // SAFETY: `file` é um descritor válido com tamanho >= 64 bytes verificado acima;
        // o mapeamento é somente-leitura (`PROT_READ`) e compartilhado (`MAP_SHARED`),
        // e o retorno `MAP_FAILED` / nulo é verificado imediatamente.
        let mapped = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                KS_SHM_PAGE_BYTES,
                libc::PROT_READ,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if mapped == libc::MAP_FAILED || mapped.is_null() {
            return Err(io::Error::last_os_error());
        }
        if !(mapped as usize).is_multiple_of(core::mem::align_of::<AtomicU64>()) {
            // SAFETY: `mapped` acabou de ser retornado por `mmap` com tamanho `KS_SHM_PAGE_BYTES`.
            unsafe {
                let _ = libc::munmap(mapped, KS_SHM_PAGE_BYTES);
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "mapeamento SHM do kill switch desalinhado para AtomicU64",
            ));
        }

        let ptr = NonNull::new(mapped.cast::<AtomicU64>()).ok_or_else(|| {
            io::Error::other("ponteiro nulo inesperado no mapeamento SHM do kill switch")
        })?;
        Ok(Self { ptr })
    }

    #[inline]
    fn words(&self) -> &[AtomicU64; KS_SHM_PAGE_WORDS] {
        // SAFETY: `self.ptr` aponta para um mapeamento válido e alinhado de 64 bytes
        // (`8 * size_of::<AtomicU64>()`) vivo por toda a duração de `&self` até `Drop`.
        unsafe { &*self.ptr.as_ptr().cast::<[AtomicU64; KS_SHM_PAGE_WORDS]>() }
    }
}

#[cfg(unix)]
impl KillSwitchPageReader for MappedKillSwitchPage {
    #[inline]
    fn read_packed_epoch_state(&self) -> u64 {
        self.words()[PACKED_WORD_INDEX].load(Ordering::Acquire)
    }

    #[inline]
    fn read_page_words(&self) -> [u64; KS_SHM_PAGE_WORDS] {
        let words = self.words();
        [
            words[0].load(Ordering::Acquire),
            words[1].load(Ordering::Acquire),
            words[2].load(Ordering::Acquire),
            words[3].load(Ordering::Acquire),
            words[4].load(Ordering::Acquire),
            words[5].load(Ordering::Acquire),
            words[6].load(Ordering::Acquire),
            words[7].load(Ordering::Acquire),
        ]
    }
}

#[cfg(unix)]
impl Drop for MappedKillSwitchPage {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` foi obtido com sucesso de `libc::mmap` com tamanho `KS_SHM_PAGE_BYTES`
        // e é desmapeado exatamente uma vez aqui.
        unsafe {
            let _ = libc::munmap(self.ptr.as_ptr().cast(), KS_SHM_PAGE_BYTES);
        }
    }
}

/// Fallback portátil para alvos não-Unix sem `libc::mmap`.
#[cfg(not(unix))]
pub(crate) struct MappedKillSwitchPage {
    file: File,
}

#[cfg(not(unix))]
impl MappedKillSwitchPage {
    pub(crate) fn map_readonly(file: &File) -> io::Result<Self> {
        let len = file.metadata()?.len();
        if len < KS_SHM_PAGE_BYTES as u64 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "página compartilhada do kill switch truncada (< 64 bytes)",
            ));
        }
        Ok(Self {
            file: file.try_clone()?,
        })
    }
}

#[cfg(not(unix))]
impl KillSwitchPageReader for MappedKillSwitchPage {
    fn read_packed_epoch_state(&self) -> u64 {
        self.read_page_words()[KS_SHM_PACKED_OFFSET / 8]
    }

    fn read_page_words(&self) -> [u64; KS_SHM_PAGE_WORDS] {
        use std::io::{Read, Seek, SeekFrom};
        let mut buf = [0u8; KS_SHM_PAGE_BYTES];
        let mut f = &self.file;
        if f.seek(SeekFrom::Start(0)).is_err() || f.read_exact(&mut buf).is_err() {
            return [0u64; KS_SHM_PAGE_WORDS];
        }
        let mut out = [0u64; KS_SHM_PAGE_WORDS];
        for (idx, chunk) in buf.chunks_exact(8).enumerate() {
            out[idx] = u64::from_le_bytes(chunk.try_into().unwrap());
        }
        out
    }
}

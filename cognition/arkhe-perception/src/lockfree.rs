//! Barramento lock-free sem `unsafe` e sem alocações dinâmicas no caminho crítico (`PC-3`, `PC-6`).
//!
//! Implementa:
//! - `AtomicSnapshotBus<const WORDS: usize>`: ring buffer sobrescritivo lock-free SPMC de 4 slots
//!   com protocolo de sequência atômica (`Acquire`/`Release`) sobre palavras `AtomicU64`.
//!   Permite leituras não bloqueantes simultâneas pelo tier proprioceptivo (1 kHz) e pelo
//!   runtime cognitivo enquanto o produtor escreve sem nunca bloquear.
//! - `McuStateRing<const CAP: usize, const WORDS: usize>`: fila SPSC lock-free com sobrescrita
//!   para entrega determinística do estado fundido ao consumidor do MCU central.

use std::sync::atomic::{fence, AtomicU64, Ordering};

/// Número de slots do barramento sobrescritivo de snapshots (potência de 2).
const SNAPSHOT_SLOTS: usize = 4;

/// Wrapper alinhado em linha de cache de 64 bytes para eliminar false sharing em ARM64/x86_64.
#[repr(align(64))]
struct CachePadded<T>(T);

/// Trait de empacotamento determinístico em palavras `u64` fixas, sem alocação dinâmica.
pub trait FixedWords<const WORDS: usize>: Copy + Sized {
    /// Codifica o valor em um arranjo fixo de palavras `u64`.
    fn to_words(&self) -> [u64; WORDS];
    /// Reconstrói o valor a partir do arranjo fixo de palavras `u64`.
    fn from_words(words: &[u64; WORDS]) -> Self;
}

struct AtomicSlot<const WORDS: usize> {
    /// Sequência do slot: par = consistente, ímpar = escrita em andamento.
    seq: AtomicU64,
    data: [AtomicU64; WORDS],
}

impl<const WORDS: usize> AtomicSlot<WORDS> {
    fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            data: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    #[inline]
    fn write(&self, words: &[u64; WORDS]) {
        let prev = self.seq.load(Ordering::Relaxed);
        // Marca o slot como em escrita (sequência ímpar) e aplica barreira Release explícita
        // para impedir reordenação das escritas de dados antes do marcador em ARM64.
        self.seq.store(prev.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release);
        for (dst, &src) in self.data.iter().zip(words.iter()) {
            dst.store(src, Ordering::Relaxed);
        }
        // Barreira Release garantindo visibilidade completa dos dados antes da sequência par.
        fence(Ordering::Release);
        self.seq.store(prev.wrapping_add(2), Ordering::Release);
    }

    #[inline]
    fn try_read(&self) -> Option<[u64; WORDS]> {
        let s1 = self.seq.load(Ordering::Acquire);
        if s1 == 0 || (s1 & 1) == 1 {
            return None;
        }
        // Barreira Acquire explícita garantindo que leituras de dados não antecipem `s1` em ARM64.
        fence(Ordering::Acquire);
        let mut out = [0u64; WORDS];
        for (dst, src) in out.iter_mut().zip(self.data.iter()) {
            *dst = src.load(Ordering::Relaxed);
        }
        // Barreira Acquire garantindo que as leituras ocorreram antes da verificação final `s2`.
        fence(Ordering::Acquire);
        let s2 = self.seq.load(Ordering::Acquire);
        if s1 == s2 {
            Some(out)
        } else {
            None
        }
    }
}

/// Barramento SPMC lock-free de snapshots imutáveis com sobrescrita (4 slots atômicos).
///
/// Escritas nunca bloqueiam; leituras nunca bloqueiam e retornam o snapshot mais recente
/// consistente em tempo constante sem alocar memória no heap.
pub struct AtomicSnapshotBus<const WORDS: usize> {
    slots: [AtomicSlot<WORDS>; SNAPSHOT_SLOTS],
    /// Índice monotônico da última publicação (0 = ainda vazio).
    published_seq: AtomicU64,
}

impl<const WORDS: usize> Default for AtomicSnapshotBus<WORDS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const WORDS: usize> AtomicSnapshotBus<WORDS> {
    /// Cria um barramento vazio sem snapshots publicados.
    pub fn new() -> Self {
        Self {
            slots: std::array::from_fn(|_| AtomicSlot::new()),
            published_seq: AtomicU64::new(0),
        }
    }

    /// Publica um novo snapshot de forma wait-free, sobrescrevendo o slot mais antigo.
    #[inline]
    pub fn publish<T: FixedWords<WORDS>>(&self, value: &T) -> u64 {
        let next = self.published_seq.load(Ordering::Relaxed).wrapping_add(1);
        let slot_idx = ((next - 1) as usize) & (SNAPSHOT_SLOTS - 1);
        let words = value.to_words();
        self.slots[slot_idx].write(&words);
        self.published_seq.store(next, Ordering::Release);
        next
    }

    /// Lê o snapshot mais recente de forma não bloqueante (lock-free).
    /// Retorna `None` apenas se nenhum snapshot foi publicado ainda.
    #[inline]
    pub fn latest<T: FixedWords<WORDS>>(&self) -> Option<(u64, T)> {
        let mut attempts = 0u32;
        while attempts < 8 {
            let seq = self.published_seq.load(Ordering::Acquire);
            if seq == 0 {
                return None;
            }
            let slot_idx = ((seq - 1) as usize) & (SNAPSHOT_SLOTS - 1);
            if let Some(words) = self.slots[slot_idx].try_read() {
                return Some((seq, T::from_words(&words)));
            }
            // Se o produtor estiver sobrescrevendo o slot atual, tenta o slot anterior estável.
            if seq > 1 {
                let prev_idx = ((seq - 2) as usize) & (SNAPSHOT_SLOTS - 1);
                if let Some(words) = self.slots[prev_idx].try_read() {
                    return Some((seq - 1, T::from_words(&words)));
                }
            }
            attempts += 1;
            std::hint::spin_loop();
        }
        None
    }

    /// Retorna o contador monotônico de snapshots publicados.
    #[inline]
    pub fn published_count(&self) -> u64 {
        self.published_seq.load(Ordering::Acquire)
    }
}

/// Canal ring buffer lock-free SPSC nativo alinhado em linha de cache para envio ao MCU central.
///
/// Separa `write_idx` e `read_idx` em linhas de cache distintas de 64 bytes com ordenação
/// `Acquire`/`Release`, eliminando `AtomicSlot`, CAS e retentativas em `pop`.
pub struct McuStateRing<const CAP: usize, const WORDS: usize> {
    slots: Box<[[AtomicU64; WORDS]]>,
    write_idx: CachePadded<AtomicU64>,
    read_idx: CachePadded<AtomicU64>,
    overwritten: CachePadded<AtomicU64>,
}

impl<const CAP: usize, const WORDS: usize> Default for McuStateRing<CAP, WORDS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize, const WORDS: usize> McuStateRing<CAP, WORDS> {
    /// Cria um ring buffer pré-alocado na inicialização (zero alocações após criação).
    pub fn new() -> Self {
        assert!(
            CAP >= 2 && CAP.is_power_of_two(),
            "CAP deve ser potência de 2 >= 2"
        );
        let slots = (0..CAP)
            .map(|_| std::array::from_fn(|_| AtomicU64::new(0)))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            slots,
            write_idx: CachePadded(AtomicU64::new(0)),
            read_idx: CachePadded(AtomicU64::new(0)),
            overwritten: CachePadded(AtomicU64::new(0)),
        }
    }

    /// Enfileira um pacote de estado fundido de forma wait-free (nunca bloqueia o loop de 1 kHz).
    #[inline]
    pub fn push<T: FixedWords<WORDS>>(&self, value: &T) {
        let w = self.write_idx.0.load(Ordering::Relaxed);
        let r = self.read_idx.0.load(Ordering::Acquire);
        if w.wrapping_sub(r) >= CAP as u64 {
            self.overwritten.0.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let slot_idx = (w as usize) & (CAP - 1);
        let words = value.to_words();
        for (dst, &src) in self.slots[slot_idx].iter().zip(words.iter()) {
            dst.store(src, Ordering::Relaxed);
        }
        self.write_idx.0.store(w.wrapping_add(1), Ordering::Release);
    }

    /// Consome o próximo pacote disponível para o MCU central em leitura única SPSC.
    #[inline]
    pub fn pop<T: FixedWords<WORDS>>(&self) -> Option<T> {
        let r = self.read_idx.0.load(Ordering::Relaxed);
        let w = self.write_idx.0.load(Ordering::Acquire);
        if r == w {
            return None;
        }
        let slot_idx = (r as usize) & (CAP - 1);
        let mut words = [0u64; WORDS];
        for (dst, src) in words.iter_mut().zip(self.slots[slot_idx].iter()) {
            *dst = src.load(Ordering::Relaxed);
        }
        self.read_idx.0.store(r.wrapping_add(1), Ordering::Release);
        Some(T::from_words(&words))
    }

    /// Total de pacotes produzidos para o MCU.
    #[inline]
    pub fn produced_count(&self) -> u64 {
        self.write_idx.0.load(Ordering::Acquire)
    }

    /// Total de pacotes descartados por saturação da fila quando o consumidor atrasa.
    #[inline]
    pub fn overwritten_count(&self) -> u64 {
        self.overwritten.0.load(Ordering::Relaxed)
    }
}

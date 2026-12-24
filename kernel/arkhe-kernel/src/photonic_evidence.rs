//! Camada de evidência fotônica fail-closed (V1/H5 + Ring 6) acoplada ao `PhotonicFinalitySink`.
//!
//! Reutiliza [`arkhe_core::evidence::EvidenceEnvelope`], [`arkhe_core::evidence::EvidenceCommitter`]
//! e o motor MMR canônico [`arkhe_verify_core::rbb::mmr::Frontier`] (mesma primitiva do `MmrLog`),
//! sem introduzir motor de decisão nem armazenamento paralelo.

use arkhe_core::evidence::{EvidenceCommitter, EvidenceEnvelope};
use arkhe_core::photonic::{PhotonicEvidenceProvider, PhotonicRejection, Ring6EscalationEvent};
use arkhe_core::Digest32;
use arkhe_verify_core::rbb::mmr::{self, Frontier, Proof};
use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Requisição de efetivação fotônica sujeita à verificação fail-closed de telemetria gNMI,
/// tripwire `pre-FEC BER` e reconciliação de fingerprint óptico de E/S.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhotonicFinalityRequest {
    /// Identificador canônico (digest) do sujeito/enlace alvo da efetivação.
    pub subject: Digest32,
    /// Digest esperado do tráfego de egresso autorizado para reconciliação no network tap.
    pub expected_egress_digest: Digest32,
    /// Digest do recibo de efetivação que deve coincidir com o fingerprint óptico.
    pub receipt_digest: Digest32,
    /// Digest opcional da política ativa vinculada à efetivação.
    pub policy_digest: Option<Digest32>,
    /// Pais causais explícitos adicionais a encadear no [`EvidenceEnvelope`].
    pub causal_parents: Vec<Digest32>,
    /// Instante atual (em nanossegundos) usado na validação de frescor gNMI `<= 100 ms`.
    pub now_ns: u64,
}

/// Recibo retornado após efetivação fotônica reconciliada e ancorada no log MMR V1/H5.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhotonicFinalityReceipt {
    /// Envelope canônico gravado no [`EvidenceCommitter`] (V1/H5).
    pub envelope: EvidenceEnvelope,
    /// Hash do registro retornado pelo [`EvidenceCommitter`].
    pub committed_hash: Digest32,
}

/// Destino de eventos de escalonamento `L2`/`L3` em Ring 6 quando o tripwire `pre-FEC BER` dispara.
#[async_trait]
pub trait Ring6EscalationSink: Send + Sync {
    /// Emite um evento estruturado de escalonamento Ring 6 (`L2` ou `L3`).
    async fn emit_escalation(&self, event: Ring6EscalationEvent) -> Result<(), String>;
}

/// Implementação em memória de [`Ring6EscalationSink`] para auditoria e testes de integração.
#[derive(Debug, Default)]
pub struct InMemoryRing6EscalationSink {
    events: Mutex<Vec<Ring6EscalationEvent>>,
}

impl InMemoryRing6EscalationSink {
    /// Cria um coletor vazio de eventos de escalonamento Ring 6.
    pub fn new() -> Self {
        Self::default()
    }

    /// Retorna cópia imutável dos eventos de escalonamento Ring 6 emitidos em ordem cronológica.
    pub fn events(&self) -> Vec<Ring6EscalationEvent> {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

#[async_trait]
impl Ring6EscalationSink for InMemoryRing6EscalationSink {
    async fn emit_escalation(&self, event: Ring6EscalationEvent) -> Result<(), String> {
        self.events
            .lock()
            .map_err(|_| "lock envenenado no Ring6EscalationSink".to_string())?
            .push(event);
        Ok(())
    }
}

#[derive(Debug, Default)]
struct MmrEvidenceState {
    frontier: Frontier,
    records: Vec<[u8; 32]>,
    envelopes: HashMap<Digest32, (u64, EvidenceEnvelope)>,
}

/// Implementação de [`EvidenceCommitter`] sobre o motor MMR V1/H5 (`arkhe_verify_core::rbb::mmr::Frontier`),
/// preservando inclusão verificável (`prove`) e integridade idempotente dos [`EvidenceEnvelope`]s.
#[derive(Debug, Default)]
pub struct MmrEvidenceCommitter {
    state: Mutex<MmrEvidenceState>,
}

impl MmrEvidenceCommitter {
    /// Cria um committer MMR V1/H5 vazio.
    pub fn new() -> Self {
        Self::default()
    }

    /// Retorna a quantidade total de folhas ancoradas no MMR V1/H5.
    pub fn leaf_count(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .frontier
            .count
    }

    /// Retorna a raiz MMR atual (V1/H5).
    pub fn root(&self) -> Result<[u8; 32], String> {
        self.state
            .lock()
            .map_err(|_| "lock envenenado no MmrEvidenceCommitter".to_string())?
            .frontier
            .root()
            .map_err(|e| format!("falha ao calcular raiz MMR: {e}"))
    }

    /// Recupera o `(leaf_index, EvidenceEnvelope)` armazenado para o `record_hash` informado.
    pub fn get_envelope(&self, record_hash: Digest32) -> Option<(u64, EvidenceEnvelope)> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .envelopes
            .get(&record_hash)
            .cloned()
    }

    /// Gera prova de inclusão MMR (`rbb::mmr::Proof`) para a folha indicada.
    pub fn prove(&self, leaf_index: u64) -> Result<Proof, String> {
        let guard = self
            .state
            .lock()
            .map_err(|_| "lock envenenado no MmrEvidenceCommitter".to_string())?;
        let idx = usize::try_from(leaf_index).map_err(|_| "overflow em leaf_index".to_string())?;
        mmr::prove(&guard.records, idx).map_err(|e| format!("falha ao gerar prova MMR: {e}"))
    }
}

#[async_trait]
impl EvidenceCommitter for MmrEvidenceCommitter {
    async fn append_verified(&self, evidence: EvidenceEnvelope) -> Result<Digest32, String> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| "lock envenenado no MmrEvidenceCommitter".to_string())?;
        let leaf = *evidence.record_hash.as_bytes();
        if let Some((_, existing)) = guard.envelopes.get(&evidence.record_hash) {
            if existing != &evidence {
                return Err(format!(
                    "violação de integridade MMR para record_hash {}",
                    evidence.record_hash
                ));
            }
            return Ok(evidence.record_hash);
        }
        let leaf_index = guard
            .frontier
            .append(&leaf)
            .map_err(|e| format!("falha ao anexar folha MMR: {e}"))?;
        guard.records.push(leaf);
        guard
            .envelopes
            .insert(evidence.record_hash, (leaf_index, evidence.clone()));
        Ok(evidence.record_hash)
    }
}

/// Sink de efetivação fotônica fail-closed acoplado ao [`PhotonicEvidenceProvider`],
/// ao [`EvidenceCommitter`] (MMR V1/H5) e ao [`Ring6EscalationSink`] (Ring 6).
pub struct PhotonicFinalitySink<P, C, E> {
    provider: Arc<P>,
    committer: Arc<C>,
    ring6_sink: Arc<E>,
    last_evidence_hash: Mutex<Option<Digest32>>,
}

impl<P, C, E> PhotonicFinalitySink<P, C, E>
where
    P: PhotonicEvidenceProvider,
    C: EvidenceCommitter,
    E: Ring6EscalationSink,
{
    /// Constrói um [`PhotonicFinalitySink`] acoplado ao provedor de evidências,
    /// ao committer V1/H5 e ao destino de escalonamento Ring 6.
    pub fn new(provider: Arc<P>, committer: Arc<C>, ring6_sink: Arc<E>) -> Self {
        Self {
            provider,
            committer,
            ring6_sink,
            last_evidence_hash: Mutex::new(None),
        }
    }

    /// Retorna o último `record_hash` encadeado na trilha V1/H5 deste sink, se houver.
    pub fn last_evidence_hash(&self) -> Option<Digest32> {
        *self
            .last_evidence_hash
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Executa a efetivação fotônica sob política estritamente fail-closed:
    /// 1. Valida telemetria gNMI (`window_ms <= 100`, frescor `<= 100 ms`).
    /// 2. Avalia tripwire `pre-FEC BER` (`> 1 década/dia` -> `L2`/`L3` em Ring 6 + rejeição).
    /// 3. Reconcilia fingerprint óptico de E/S via network tap.
    /// 4. Grava [`EvidenceEnvelope`] encadeado no log MMR V1/H5.
    pub async fn commit_finality(
        &self,
        request: PhotonicFinalityRequest,
    ) -> Result<PhotonicFinalityReceipt, PhotonicRejection> {
        let _ = (&self.provider, &self.committer, &self.ring6_sink, request);
        unimplemented!(
            "Commit B: acoplar PhotonicEvidenceProvider, reconciliação V1/H5 e tripwire Ring 6"
        )
    }
}

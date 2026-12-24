//! Consumidor fail-closed de evidência fotônica ([`PhotonicFinalitySink`]) acoplado ao
//! buffer lock-free de telemetria gNMI (100 ms), `network tap` e log hash-chained `MmrLog` (V1/H5).
//!
//! Reutiliza [`arkhe_core::evidence::EvidenceEnvelope`] e [`arkhe_verify_core::rbb::mmr::Frontier`]
//! (e acopla diretamente a [`crate::governed_execution::MmrLog`] quando a feature
//! `sqlite-activation` está habilitada) sem introduzir daemon externo.

use arkhe_core::evidence::EvidenceEnvelope;
use arkhe_core::photonic::{
    PhotonicEscalationLevel, PhotonicEvidenceError, PhotonicSnapshotProvider,
    PhotonicTelemetrySnapshot, PhotonicVerificationPolicy, PHOTONIC_EVIDENCE_ENVELOPE_KIND,
    PHOTONIC_TRIPWIRE_ENVELOPE_KIND,
};
use arkhe_core::Digest32;
use arkhe_verify_core::rbb::mmr::{self, Frontier, Proof};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use thiserror::Error;

/// Tipo de folha fotônica registrada no log MMR (V1/H5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhotonicMmrLeafKind {
    /// Evidência fotônica gNMI + fingerprint de I/O reconciliado em H5.
    PhotonicEvidence,
    /// Evento de escalonamento de tripwire `pre-FEC BER` (`PHOT-I12`) para `L2`/`L3`/`Ring6`.
    PhotonicTripwireEscalation,
}

/// Entrada append-only registrada no [`PhotonicMmrLog`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhotonicMmrEntry {
    pub leaf_index: u64,
    pub dedup_key: String,
    pub kind: PhotonicMmrLeafKind,
    pub record: [u8; 32],
}

/// Contrato de ancoragem idempotente em log MMR (V1/H5) consumido pelo [`PhotonicFinalitySink`].
///
/// Implementado tanto por [`PhotonicMmrLog`] (disponível sem features opcionais) quanto por
/// [`crate::governed_execution::MmrLog`] (quando `sqlite-activation` está habilitada).
pub trait PhotonicMmrAppender {
    /// Acrescenta uma folha fotônica de forma idempotente pelo `dedup_key`.
    fn append_photonic_leaf(
        &mut self,
        dedup_key: String,
        kind: PhotonicMmrLeafKind,
        record_hash: [u8; 32],
        sequence: u64,
    ) -> Result<u64, String>;
}

/// Log append-only MMR (V1/H5) respaldado por [`arkhe_verify_core::rbb::mmr::Frontier`]
/// para ancoragem de evidências fotônicas e escalonamentos `PHOT-I12` independentemente
/// da feature opcional `sqlite-activation`.
#[derive(Debug, Default)]
pub struct PhotonicMmrLog {
    frontier: Frontier,
    entries: Vec<PhotonicMmrEntry>,
}

impl PhotonicMmrLog {
    /// Cria um log MMR fotônico vazio.
    pub fn new() -> Self {
        Self::default()
    }

    /// Acrescenta uma folha de forma idempotente pelo `dedup_key`.
    pub fn append_idempotent(
        &mut self,
        dedup_key: impl Into<String>,
        kind: PhotonicMmrLeafKind,
        record: [u8; 32],
    ) -> Result<u64, String> {
        let dedup_key = dedup_key.into();
        if let Some(existing) = self.entries.iter().find(|e| e.dedup_key == dedup_key) {
            if existing.record != record {
                return Err(format!("digest divergente para chave MMR {dedup_key}"));
            }
            return Ok(existing.leaf_index);
        }
        let leaf_index = self
            .frontier
            .append(&record)
            .map_err(|e| format!("falha ao anexar folha no MMR fotônico: {e}"))?;
        self.entries.push(PhotonicMmrEntry {
            leaf_index,
            dedup_key,
            kind,
            record,
        });
        Ok(leaf_index)
    }

    /// Total de folhas atualmente ancoradas na fronteira MMR.
    pub fn leaf_count(&self) -> u64 {
        self.frontier.count
    }

    /// Quantidade de folhas de um determinado [`PhotonicMmrLeafKind`].
    pub fn count_kind(&self, kind: PhotonicMmrLeafKind) -> usize {
        self.entries.iter().filter(|e| e.kind == kind).count()
    }

    /// Localiza o índice da folha pelo digest de 32 bytes.
    pub fn leaf_index_for_record(&self, record: &[u8; 32]) -> Option<u64> {
        self.entries
            .iter()
            .find(|e| &e.record == record)
            .map(|e| e.leaf_index)
    }

    /// Gera prova de inclusão MMR (`rbb::mmr::Proof`) para a folha `leaf_index`.
    pub fn prove(&self, leaf_index: u64) -> Result<Proof, String> {
        let records: Vec<[u8; 32]> = self.entries.iter().map(|e| e.record).collect();
        let idx = usize::try_from(leaf_index).map_err(|_| "overflow em leaf_index".to_owned())?;
        mmr::prove(&records, idx).map_err(|e| format!("falha ao gerar prova MMR: {e}"))
    }

    /// Raiz atual do MMR.
    pub fn root(&self) -> Result<[u8; 32], String> {
        self.frontier
            .root()
            .map_err(|e| format!("falha ao calcular raiz MMR: {e}"))
    }
}

impl PhotonicMmrAppender for PhotonicMmrLog {
    fn append_photonic_leaf(
        &mut self,
        dedup_key: String,
        kind: PhotonicMmrLeafKind,
        record_hash: [u8; 32],
        _sequence: u64,
    ) -> Result<u64, String> {
        self.append_idempotent(dedup_key, kind, record_hash)
    }
}

#[cfg(feature = "sqlite-activation")]
impl PhotonicMmrAppender for crate::governed_execution::MmrLog {
    fn append_photonic_leaf(
        &mut self,
        dedup_key: String,
        kind: PhotonicMmrLeafKind,
        record_hash: [u8; 32],
        sequence: u64,
    ) -> Result<u64, String> {
        let leaf_kind = match kind {
            PhotonicMmrLeafKind::PhotonicEvidence => {
                crate::governed_execution::MmrLeafKind::PhotonicEvidence
            }
            PhotonicMmrLeafKind::PhotonicTripwireEscalation => {
                crate::governed_execution::MmrLeafKind::PhotonicTripwireEscalation
            }
        };
        self.append_idempotent(dedup_key, leaf_kind, record_hash, sequence)
            .map_err(|err| format!("{err:?}"))
    }
}

/// Requisição de verificação e ancoragem de finalização fotônica no `MmrLog` (V1/H5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhotonicFinalityRequest {
    /// Sujeito canônico vinculado ao [`EvidenceEnvelope`] (ex.: digest da intenção/recibo).
    pub subject: Digest32,
    /// Fingerprint BLAKE3 esperado do fluxo de I/O para reconciliação com o `network tap`.
    pub expected_io_fingerprint: Digest32,
    /// Digest opcional da política ativa vinculada à operação.
    pub policy_digest: Option<Digest32>,
    /// Pais causais anteriores para encadeamento no grafo de evidências.
    pub causal_parents: Vec<Digest32>,
    /// Timestamp atual em milissegundos usado na verificação fail-closed de frescor gNMI.
    pub now_ms: u64,
}

/// Registro auditável de evidência fotônica reconciliada e gravada no `MmrLog` (H5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhotonicReconciledRecord {
    /// Envelope canônico reutilizando [`EvidenceEnvelope`].
    pub envelope: EvidenceEnvelope,
    /// Índice da folha recém-inserida (ou idempotente) no `MmrLog`.
    pub mmr_leaf_index: u64,
    /// Snapshot imutável validado que originou a evidência.
    pub snapshot: PhotonicTelemetrySnapshot,
}

/// Registro auditável de escalonamento acionado pelo tripwire `pre-FEC BER` (`PHOT-I12`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhotonicTripwireEscalationRecord {
    /// Envelope canônico do evento de tripwire gravado no `MmrLog`.
    pub envelope: EvidenceEnvelope,
    /// Índice da folha de escalonamento gravada no `MmrLog`.
    pub mmr_leaf_index: u64,
    /// Snapshot óptico que violou o limiar `pre-FEC BER`.
    pub snapshot: PhotonicTelemetrySnapshot,
    /// Nível determinístico de escalonamento (`L2Degraded` ou `L3Ring6Quarantine`).
    pub level: PhotonicEscalationLevel,
    /// Camadas/anéis de contenção acionados (ex.: `["L2", "L3", "Ring6"]`).
    pub escalation_targets: &'static [&'static str],
    /// Limiar `pre-FEC BER` (escala `10^12`) violado.
    pub threshold_e12: u64,
}

/// Motivo fail-closed de recusa de finalização no [`PhotonicFinalitySink`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PhotonicFinalityRejection {
    #[error("evidência fotônica rejeitada (fail-closed): {0}")]
    Evidence(#[from] PhotonicEvidenceError),

    #[error(
        "finalização bloqueada por tripwire pre-FEC BER (PHOT-I12): level={:?}, alvos={:?}, mmr_leaf={}",
        .0.level,
        .0.escalation_targets,
        .0.mmr_leaf_index
    )]
    TripwireEscalated(Box<PhotonicTripwireEscalationRecord>),

    #[error("falha ao registrar evidência fotônica no MmrLog (V1/H5): {0}")]
    MmrStorage(String),
}

/// Métricas atômicas de cobertura gNMI e reconciliação de fingerprint de I/O.
#[derive(Debug, Default)]
pub struct PhotonicFinalityMetrics {
    /// Total de avaliações aceitas com telemetria gNMI fresca e fingerprint reconciliado.
    pub gnmi_telemetry_verified: AtomicU64,
    /// Total de avaliações rejeitadas (ausente, obsoleta, divergente ou tripwire).
    pub gnmi_telemetry_rejected: AtomicU64,
    /// Total de fingerprints de I/O reconciliados com sucesso e ancorados no H5 (`MmrLog`).
    pub io_fingerprint_reconciled: AtomicU64,
    /// Total de divergências de fingerprint de I/O detectadas e bloqueadas.
    pub io_fingerprint_mismatches: AtomicU64,
    /// Total de escalonamentos de tripwire `pre-FEC BER` (`PHOT-I12`) gravados no `MmrLog`.
    pub prefec_ber_escalations: AtomicU64,
}

impl PhotonicFinalityMetrics {
    /// Fração `[0.0, 1.0]` correspondente à métrica `photonic-gnmi-telemetry-coverage`.
    pub fn gnmi_telemetry_coverage_ratio(&self) -> f64 {
        let ok = self.gnmi_telemetry_verified.load(Ordering::Relaxed);
        let rejected = self.gnmi_telemetry_rejected.load(Ordering::Relaxed);
        let total = ok.saturating_add(rejected);
        if total == 0 {
            0.0
        } else {
            (ok as f64) / (total as f64)
        }
    }

    /// Fração `[0.0, 1.0]` correspondente à métrica `photonic-io-fingerprint-reconciled`.
    pub fn io_fingerprint_reconciled_ratio(&self) -> f64 {
        let ok = self.io_fingerprint_reconciled.load(Ordering::Relaxed);
        let mismatches = self.io_fingerprint_mismatches.load(Ordering::Relaxed);
        let total = ok.saturating_add(mismatches);
        if total == 0 {
            0.0
        } else {
            (ok as f64) / (total as f64)
        }
    }
}

/// Consumidor fail-closed de telemetria gNMI e `network tap` que valida cada finalização
/// contra o buffer lock-free e ancora evidências/escalonamentos no `MmrLog` (V1/H5).
pub struct PhotonicFinalitySink {
    provider: Arc<dyn PhotonicSnapshotProvider>,
    policy: PhotonicVerificationPolicy,
    metrics: Arc<PhotonicFinalityMetrics>,
}

impl PhotonicFinalitySink {
    /// Constrói um [`PhotonicFinalitySink`] validando imediatamente a política configurada.
    pub fn new(
        provider: Arc<dyn PhotonicSnapshotProvider>,
        policy: PhotonicVerificationPolicy,
    ) -> Result<Self, PhotonicEvidenceError> {
        policy.validate()?;
        Ok(Self {
            provider,
            policy,
            metrics: Arc::new(PhotonicFinalityMetrics::default()),
        })
    }

    /// Constrói um [`PhotonicFinalitySink`] com a política padrão (`250 ms`, limiares `PHOT-I12`).
    pub fn with_default_policy(provider: Arc<dyn PhotonicSnapshotProvider>) -> Self {
        Self {
            provider,
            policy: PhotonicVerificationPolicy::default(),
            metrics: Arc::new(PhotonicFinalityMetrics::default()),
        }
    }

    /// Retorna as métricas atômicas de cobertura gNMI e reconciliação de fingerprint.
    pub fn metrics(&self) -> Arc<PhotonicFinalityMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Retorna a política de verificação fotônica ativa.
    pub fn policy(&self) -> PhotonicVerificationPolicy {
        self.policy
    }

    /// Consome o snapshot lock-free mais recente de forma fail-closed, valida frescor gNMI,
    /// tripwire `pre-FEC BER` (`PHOT-I12`) e reconciliação do fingerprint de I/O, gravando o
    /// [`EvidenceEnvelope`] correspondente no log MMR (V1/H5).
    pub fn verify_and_record<M: PhotonicMmrAppender>(
        &self,
        request: &PhotonicFinalityRequest,
        mmr: &mut M,
    ) -> Result<PhotonicReconciledRecord, PhotonicFinalityRejection> {
        self.policy.validate()?;

        if !self.provider.is_healthy() {
            self.metrics
                .gnmi_telemetry_rejected
                .fetch_add(1, Ordering::Relaxed);
            return Err(PhotonicFinalityRejection::Evidence(
                PhotonicEvidenceError::CollectorUnavailable(
                    "provedor de telemetria fotônica reportou estado não saudável".into(),
                ),
            ));
        }

        let snapshot = match self.provider.latest_snapshot() {
            Ok(Some(snap)) => snap,
            Ok(None) => {
                self.metrics
                    .gnmi_telemetry_rejected
                    .fetch_add(1, Ordering::Relaxed);
                return Err(PhotonicFinalityRejection::Evidence(
                    PhotonicEvidenceError::MissingTelemetry,
                ));
            }
            Err(err) => {
                self.metrics
                    .gnmi_telemetry_rejected
                    .fetch_add(1, Ordering::Relaxed);
                return Err(PhotonicFinalityRejection::Evidence(err));
            }
        };

        if let Err(err) = snapshot.validate_freshness(request.now_ms, &self.policy) {
            self.metrics
                .gnmi_telemetry_rejected
                .fetch_add(1, Ordering::Relaxed);
            return Err(PhotonicFinalityRejection::Evidence(err));
        }

        // Tripwire PHOT-I12: avaliado antes da finalização nominal para registrar o evento
        // de escalonamento L2/L3/Ring6 no MmrLog (V1/H5) e bloquear a operação fail-closed.
        let escalation_level = self.policy.classify_prefec_ber(snapshot.pre_fec_ber_e12);
        if escalation_level.requires_escalation() {
            let threshold_e12 = match escalation_level {
                PhotonicEscalationLevel::L3Ring6Quarantine => {
                    self.policy.prefec_ber_l3_ring6_threshold_e12
                }
                PhotonicEscalationLevel::L2Degraded => self.policy.prefec_ber_l2_threshold_e12,
                PhotonicEscalationLevel::Nominal => unreachable!(),
            };
            let envelope = snapshot.to_evidence_envelope(
                PHOTONIC_TRIPWIRE_ENVELOPE_KIND,
                request.subject,
                request.policy_digest,
                request.causal_parents.clone(),
            );
            let dedup_key = format!(
                "photonic:tripwire:{}:{}",
                envelope.record_hash.to_hex(),
                snapshot.sequence
            );
            let mmr_leaf_index = mmr
                .append_photonic_leaf(
                    dedup_key,
                    PhotonicMmrLeafKind::PhotonicTripwireEscalation,
                    envelope.record_hash.0,
                    snapshot.sequence,
                )
                .map_err(PhotonicFinalityRejection::MmrStorage)?;

            self.metrics
                .prefec_ber_escalations
                .fetch_add(1, Ordering::Relaxed);
            self.metrics
                .gnmi_telemetry_rejected
                .fetch_add(1, Ordering::Relaxed);

            return Err(PhotonicFinalityRejection::TripwireEscalated(Box::new(
                PhotonicTripwireEscalationRecord {
                    envelope,
                    mmr_leaf_index,
                    snapshot,
                    level: escalation_level,
                    escalation_targets: escalation_level.escalation_targets(),
                    threshold_e12,
                },
            )));
        }

        if let Err(err) = snapshot.verify_io_fingerprint(request.expected_io_fingerprint) {
            self.metrics
                .io_fingerprint_mismatches
                .fetch_add(1, Ordering::Relaxed);
            self.metrics
                .gnmi_telemetry_rejected
                .fetch_add(1, Ordering::Relaxed);
            return Err(PhotonicFinalityRejection::Evidence(err));
        }

        let envelope = snapshot.to_evidence_envelope(
            PHOTONIC_EVIDENCE_ENVELOPE_KIND,
            request.subject,
            request.policy_digest,
            request.causal_parents.clone(),
        );
        let dedup_key = format!(
            "photonic:evidence:{}:{}",
            envelope.record_hash.to_hex(),
            snapshot.sequence
        );
        let mmr_leaf_index = mmr
            .append_photonic_leaf(
                dedup_key,
                PhotonicMmrLeafKind::PhotonicEvidence,
                envelope.record_hash.0,
                snapshot.sequence,
            )
            .map_err(PhotonicFinalityRejection::MmrStorage)?;

        self.metrics
            .gnmi_telemetry_verified
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .io_fingerprint_reconciled
            .fetch_add(1, Ordering::Relaxed);

        Ok(PhotonicReconciledRecord {
            envelope,
            mmr_leaf_index,
            snapshot,
        })
    }
}

/// Camada de evidência fotônica fail-closed (V1/H5 + Ring 6) acoplada ao `PhotonicFinalitySink`.
///
/// Reutiliza [`arkhe_core::evidence::EvidenceEnvelope`], [`arkhe_core::evidence::EvidenceCommitter`]
/// e o motor MMR canônico [`arkhe_verify_core::rbb::mmr::Frontier`] (mesma primitiva do `MmrLog`),
/// sem introduzir motor de decisão nem armazenamento paralelo.
pub mod evidence_layer {
    use arkhe_core::evidence::{EvidenceCommitter, EvidenceEnvelope};
    use arkhe_core::photonic::evidence_layer::{
        build_photonic_finality_envelope, build_ring6_escalation_envelope,
        PhotonicEvidenceProvider, PhotonicRejection, Ring6EscalationEvent,
    };
    use arkhe_core::photonic::REJECTED_LINK_DEGRADATION;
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
            let idx =
                usize::try_from(leaf_index).map_err(|_| "overflow em leaf_index".to_string())?;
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

    /// Adaptador de [`EvidenceCommitter`] diretamente sobre [`crate::governed_execution::MmrLog`] (V1/H5),
    /// disponível quando a feature `sqlite-activation` está habilitada.
    #[cfg(feature = "sqlite-activation")]
    #[derive(Debug, Clone)]
    pub struct MmrLogEvidenceCommitter {
        mmr_log: Arc<Mutex<crate::governed_execution::MmrLog>>,
    }

    #[cfg(feature = "sqlite-activation")]
    impl MmrLogEvidenceCommitter {
        /// Cria um committer acoplado diretamente a um [`crate::governed_execution::MmrLog`] compartilhado.
        pub fn new(mmr_log: Arc<Mutex<crate::governed_execution::MmrLog>>) -> Self {
            Self { mmr_log }
        }
    }

    #[cfg(feature = "sqlite-activation")]
    #[async_trait]
    impl EvidenceCommitter for MmrLogEvidenceCommitter {
        async fn append_verified(&self, evidence: EvidenceEnvelope) -> Result<Digest32, String> {
            let mut guard = self
                .mmr_log
                .lock()
                .map_err(|_| "lock envenenado no MmrLogEvidenceCommitter".to_string())?;
            guard
                .append_evidence_envelope(&evidence)
                .map_err(|e| format!("falha ao ancorar EvidenceEnvelope no MmrLog: {e:?}"))?;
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
            // 1. Telemetria gNMI obrigatória (janela e frescor <= 100 ms), fail-closed.
            let sample = match self.provider.latest_gnmi_sample(request.subject).await {
                Ok(Some(sample)) => sample,
                Ok(None) => {
                    return Err(PhotonicRejection::telemetry_missing(
                        "telemetria gNMI ausente para o enlace óptico",
                    ));
                }
                Err(err) => {
                    return Err(PhotonicRejection::telemetry_missing(format!(
                        "falha ao coletar telemetria gNMI (fail-closed): {err}"
                    )));
                }
            };
            sample.validate_freshness(request.now_ns)?;

            // 2. Tripwire pre-FEC BER (> 1 década/dia -> L2/L3 em Ring 6 + REJECTED_LINK_DEGRADATION).
            if let Some((level, degradation_decades)) = sample.evaluate_prefec_ber_tripwire()? {
                let event = Ring6EscalationEvent {
                    level,
                    reason_code: REJECTED_LINK_DEGRADATION.to_string(),
                    subject: request.subject,
                    pre_fec_ber: sample.pre_fec_ber,
                    baseline_ber: sample.baseline_ber,
                    degradation_decades,
                    sampled_at_ns: sample.sampled_at_ns,
                };

                let sink_err = self.ring6_sink.emit_escalation(event.clone()).await.err();

                let parents = self.chained_parents(&request.causal_parents);
                let esc_envelope =
                    build_ring6_escalation_envelope(&event, request.policy_digest, parents);
                if let Ok(committed_hash) = self.committer.append_verified(esc_envelope).await {
                    self.record_last_hash(committed_hash);
                }

                let detail = match sink_err {
                    Some(err) => format!(
                        "degradação pre-FEC BER ({degradation_decades:.2} décadas/dia) acionou Ring 6 {:?} (alerta de entrega: {err})",
                        level
                    ),
                    None => format!(
                        "degradação pre-FEC BER ({degradation_decades:.2} décadas/dia) acionou escalonamento Ring 6 {:?}",
                        level
                    ),
                };
                return Err(PhotonicRejection::link_degradation(detail, event));
            }

            // 3. Reconciliação de fingerprint óptico de E/S via network tap, fail-closed.
            let fingerprint = match self
                .provider
                .io_fingerprint(request.subject, request.receipt_digest)
                .await
            {
                Ok(Some(fp)) => fp,
                Ok(None) => {
                    return Err(PhotonicRejection::fingerprint_mismatch(
                        "fingerprint óptico de E/S ausente no network tap",
                    ));
                }
                Err(err) => {
                    return Err(PhotonicRejection::fingerprint_mismatch(format!(
                        "falha ao consultar network tap óptico (fail-closed): {err}"
                    )));
                }
            };
            fingerprint
                .verify_reconciliation(request.expected_egress_digest, request.receipt_digest)?;

            // 4. Construção e ancoragem encadeada do EvidenceEnvelope no log MMR V1/H5.
            let causal_parents = self.chained_parents(&request.causal_parents);
            let envelope = build_photonic_finality_envelope(
                request.subject,
                &sample,
                &fingerprint,
                request.policy_digest,
                causal_parents,
            );
            let committed_hash = self
                .committer
                .append_verified(envelope.clone())
                .await
                .map_err(|err| {
                    PhotonicRejection::fingerprint_mismatch(format!(
                        "falha ao ancorar evidência fotônica no MMR V1/H5: {err}"
                    ))
                })?;
            self.record_last_hash(committed_hash);

            Ok(PhotonicFinalityReceipt {
                envelope,
                committed_hash,
            })
        }

        fn chained_parents(&self, explicit_parents: &[Digest32]) -> Vec<Digest32> {
            let mut parents = explicit_parents.to_vec();
            if let Some(prev) = self.last_evidence_hash() {
                if !parents.contains(&prev) {
                    parents.push(prev);
                }
            }
            parents
        }

        fn record_last_hash(&self, hash: Digest32) {
            *self
                .last_evidence_hash
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(hash);
        }
    }
}

#[cfg(feature = "sqlite-activation")]
pub use evidence_layer::MmrLogEvidenceCommitter;
pub use evidence_layer::{
    InMemoryRing6EscalationSink, MmrEvidenceCommitter, PhotonicFinalityReceipt, Ring6EscalationSink,
};

//! Contrato de acoplamento ablatável GWT ↔ HOT (protocolo ACAL — PR 1).
//!
//! Define o trait [`BroadcastToMetacognition`] como ponto explícito de acoplamento
//! entre a propagação global de eventos (Global Workspace Theory — GWT) e o
//! monitoramento metacognitivo de ordem superior (Higher-Order Thought — HOT).
//!
//! # Disciplina epistemológica (τ)
//! - [`NOISE_THRESHOLD`] é uma **HIPÓTESE** provisória, calibrável em runtime e
//!   a ser derivada de baseline empírico; **não** representa uma constante
//!   consolidada de literatura.
//! - Este módulo define apenas o contrato de interface e tipos de estado em
//!   memória, sem conceder autoridade de execução ou assinatura fora do
//!   `ContainmentGate`.

use arkhe_cognition_sdk::Digest32;
use serde::{Deserialize, Serialize};

/// Limiar provisório de ruído para detecção de amplificação pós-ablação do
/// monitor metacognitivo.
///
/// **HIPÓTESE:** valor inicial provisório (`0.25`), calibrável em runtime pela
/// implementação concreta e sujeito à derivação por baseline empírico; não deve
/// ser interpretado como constante consolidada de literatura.
pub const NOISE_THRESHOLD: f64 = 0.25;

/// Evento propagado pelo canal de broadcast (GWT) em direção ao monitor
/// metacognitivo (HOT).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BroadcastEvent {
    /// Identificador criptográfico do conteúdo propagado no workspace global.
    pub broadcast_id: Digest32,
    /// Módulo produtor do broadcast (ex.: `"arkhe-agent"`).
    pub source_module: String,
    /// Saliência declarada do evento em basis points (`0..=10_000`).
    pub salience_bps: u16,
    /// Nível de ruído de entrada associado ao sinal propagado (`>= 0.0`).
    pub noise_level: f64,
    /// Referências de evidência vinculadas ao evento propagado.
    pub evidence_refs: Vec<Digest32>,
}

/// Marcador de acesso emitido quando um evento de broadcast alcança atenção
/// global e passa pelo ponto de acoplamento GWT ↔ HOT.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccessMarker {
    /// Identificador do broadcast atendido.
    pub broadcast_id: Digest32,
    /// Indica se o evento foi atendido no canal de broadcast.
    pub attended: bool,
    /// Confiança calibrada emitida pelo monitor metacognitivo (`None` quando o
    /// monitor metacognitivo está lesionado/ablado).
    pub calibrated_confidence_bps: Option<u16>,
    /// Ruído efetivo observado após o ponto de acoplamento.
    pub effective_noise: f64,
    /// Limiar de ruído ativo em runtime no momento da avaliação.
    pub noise_threshold: f64,
    /// Indica se `effective_noise` excedeu `noise_threshold`.
    pub exceeds_noise_threshold: bool,
}

/// Estado observável do acoplamento GWT ↔ HOT retornado por
/// [`BroadcastToMetacognition::attended_status`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AttendedStatus {
    /// Indica se o canal de broadcast (GWT) está ativo.
    pub broadcast_active: bool,
    /// Indica se o monitor metacognitivo (HOT) está ativo.
    pub metacognition_active: bool,
    /// Indica se a calibração metacognitiva está ativa sobre os broadcasts.
    pub calibration_active: bool,
    /// Quantidade de eventos de broadcast efetivamente entregues ao monitor.
    pub monitored_events: u64,
    /// Quantidade de marcadores de acesso emitidos.
    pub access_markers_emitted: u64,
    /// Último `broadcast_id` recebido pelo canal ativo.
    pub last_broadcast_id: Option<Digest32>,
    /// Último valor de ruído efetivo registrado.
    pub last_effective_noise: f64,
    /// Limiar de ruído calibrado em runtime (padrão: [`NOISE_THRESHOLD`]).
    pub noise_threshold: f64,
    /// Indica se o ruído efetivo amplificou acima de `noise_threshold`.
    pub noise_amplified: bool,
}

/// Relatório determinístico retornado pelas chamadas de ablação
/// ([`BroadcastToMetacognition::lesion_metacognition`] e
/// [`BroadcastToMetacognition::lesion_broadcast`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LesionReport {
    /// `true` se a chamada alterou o estado ativo do subsistema acoplado;
    /// `false` em caso de no-op ou subsistema já lesionado.
    pub applied: bool,
    /// Estado anterior do subsistema antes da chamada de lesão.
    pub previous_active: bool,
    /// Estado atual do subsistema após a chamada de lesão.
    pub active_now: bool,
    /// Ruído efetivo registrado imediatamente após a chamada.
    pub effective_noise_after: f64,
    /// Contagem de eventos monitorados no momento do relatório.
    pub monitored_events: u64,
}

/// Ponto de acoplamento ablatável entre broadcast global (GWT) e monitoramento
/// metacognitivo (HOT) no protocolo ACAL.
///
/// Cada hook é explícito e ablatável por chamada para permitir testes
/// diferenciais entre o sistema acoplado, ablação do monitor metacognitivo,
/// ablação do canal de broadcast e implementações no-op/desacopladas.
pub trait BroadcastToMetacognition {
    /// Propaga um [`BroadcastEvent`] do workspace global para o monitor
    /// metacognitivo. Retorna `None` quando o canal de broadcast está lesionado.
    fn on_broadcast(&mut self, event: &BroadcastEvent) -> Option<AccessMarker>;

    /// Retorna o estado atual de atenção global, monitoramento e ruído do
    /// acoplamento GWT ↔ HOT.
    fn attended_status(&self) -> AttendedStatus;

    /// Abla (lesiona) o monitor metacognitivo (HOT), interrompendo a calibração
    /// e a atenuação de ruído sobre broadcasts subsequentes.
    fn lesion_metacognition(&mut self) -> LesionReport;

    /// Abla (lesiona) o canal de broadcast (GWT), impedindo que novos eventos
    /// cheguem ao monitor metacognitivo.
    fn lesion_broadcast(&mut self) -> LesionReport;
}

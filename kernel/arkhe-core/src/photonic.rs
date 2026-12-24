//! Contrato canônico de telemetria fotônica gNMI (100 ms), fingerprint de I/O via
//! network tap e tripwire `pre-FEC BER` (`PHOT-I12`) para consumo fail-closed pelo kernel.
//!
//! Todos os valores físicos utilizam inteiros determinísticos em ponto fixo (sem ponto
//! flutuante) para permitir serialização canônica AKG-CBOR-v1 e publicação em buffers
//! de leitura lock-free sem `unsafe`.

use crate::canonical::CanonicalEncode;
use crate::evidence::EvidenceEnvelope;
use crate::Digest32;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;

/// Intervalo padrão de coleta gNMI para transceptores CPO (100 ms).
pub const DEFAULT_GNMI_POLL_INTERVAL_MS: u64 = 100;

/// Idade máxima padrão aceita para um snapshot de telemetria gNMI antes de rejeição fail-closed.
pub const DEFAULT_MAX_TELEMETRY_STALENESS_MS: u64 = 250;

/// Escala em ponto fixo utilizada para representar `pre-FEC BER` (`10^12`).
/// Exemplo: `1e-4` é representado como `100_000_000`; `1e-3` como `1_000_000_000`.
pub const PREFEC_BER_SCALE: u64 = 1_000_000_000_000;

/// Limiar padrão `PHOT-I12` de degradação `pre-FEC BER` para escalonamento `L2` (`1e-4`).
pub const DEFAULT_PREFEC_BER_L2_THRESHOLD_E12: u64 = 100_000_000;

/// Limiar padrão `PHOT-I12` crítico de `pre-FEC BER` para escalonamento `L2`/`L3` + `Ring 6` (`1e-3`).
pub const DEFAULT_PREFEC_BER_L3_RING6_THRESHOLD_E12: u64 = 1_000_000_000;

/// Domínio BLAKE3 canônico para o digest de [`PhotonicTelemetrySnapshot`].
pub const PHOTONIC_SNAPSHOT_DOMAIN: &[u8] = b"AKG:PHOTONIC:TELEMETRY:SNAPSHOT:v1\0";

/// Domínio BLAKE3 canônico para o `record_hash` de evidência fotônica reconciliada.
pub const PHOTONIC_EVIDENCE_RECORD_DOMAIN: &[u8] = b"AKG:PHOTONIC:EVIDENCE:RECORD:v1\0";

/// Domínio BLAKE3 canônico para o `record_hash` de escalonamento de tripwire `pre-FEC BER`.
pub const PHOTONIC_TRIPWIRE_RECORD_DOMAIN: &[u8] = b"AKG:PHOTONIC:TRIPWIRE:PREFEC_BER:v1\0";

/// Identificador `kind` de [`EvidenceEnvelope`] para telemetria gNMI + fingerprint reconciliado.
pub const PHOTONIC_EVIDENCE_ENVELOPE_KIND: &str = "photonic.gnmi.evidence.v1";

/// Identificador `kind` de [`EvidenceEnvelope`] para escalonamento de tripwire `pre-FEC BER`.
pub const PHOTONIC_TRIPWIRE_ENVELOPE_KIND: &str = "photonic.tripwire.prefec_ber.v1";

/// Nível de escalonamento determinístico derivado do tripwire `pre-FEC BER` (`PHOT-I12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhotonicEscalationLevel {
    /// Enlace óptico dentro dos limites nominais.
    Nominal,
    /// Degradação `pre-FEC BER` acima do limiar `L2`: bloqueia finalização nominal e escala para `L2`.
    L2Degraded,
    /// Violação crítica `pre-FEC BER`: bloqueia finalização nominal e escala para `L2`, `L3` e `Ring 6`.
    L3Ring6Quarantine,
}

impl PhotonicEscalationLevel {
    /// Retorna os alvos de contenção acionados pelo nível de escalonamento.
    pub const fn escalation_targets(self) -> &'static [&'static str] {
        match self {
            Self::Nominal => &[],
            Self::L2Degraded => &["L2"],
            Self::L3Ring6Quarantine => &["L2", "L3", "Ring6"],
        }
    }

    /// Indica se o nível exige bloqueio fail-closed da finalização nominal.
    pub const fn requires_escalation(self) -> bool {
        !matches!(self, Self::Nominal)
    }
}

/// Política determinística de validação fail-closed para telemetria fotônica gNMI e `PHOT-I12`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhotonicVerificationPolicy {
    /// Janela máxima de obsolescência (em milissegundos) aceita para snapshots gNMI.
    pub max_staleness_ms: u64,
    /// Limiar de `pre-FEC BER` (escala `10^12`) que aciona escalonamento `L2`.
    pub prefec_ber_l2_threshold_e12: u64,
    /// Limiar de `pre-FEC BER` (escala `10^12`) que aciona escalonamento `L2`/`L3`/`Ring6`.
    pub prefec_ber_l3_ring6_threshold_e12: u64,
}

impl Default for PhotonicVerificationPolicy {
    fn default() -> Self {
        Self {
            max_staleness_ms: DEFAULT_MAX_TELEMETRY_STALENESS_MS,
            prefec_ber_l2_threshold_e12: DEFAULT_PREFEC_BER_L2_THRESHOLD_E12,
            prefec_ber_l3_ring6_threshold_e12: DEFAULT_PREFEC_BER_L3_RING6_THRESHOLD_E12,
        }
    }
}

impl PhotonicVerificationPolicy {
    /// Valida invariantes estruturais da política de verificação fotônica.
    pub fn validate(&self) -> Result<(), PhotonicEvidenceError> {
        if self.max_staleness_ms == 0 {
            return Err(PhotonicEvidenceError::InvalidPolicy(
                "max_staleness_ms deve ser maior que zero".into(),
            ));
        }
        if self.prefec_ber_l2_threshold_e12 == 0 {
            return Err(PhotonicEvidenceError::InvalidPolicy(
                "prefec_ber_l2_threshold_e12 deve ser maior que zero".into(),
            ));
        }
        if self.prefec_ber_l3_ring6_threshold_e12 < self.prefec_ber_l2_threshold_e12 {
            return Err(PhotonicEvidenceError::InvalidPolicy(
                "prefec_ber_l3_ring6_threshold_e12 não pode ser menor que prefec_ber_l2_threshold_e12"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Classifica a taxa `pre-FEC BER` (escala `10^12`) segundo o tripwire `PHOT-I12`.
    pub const fn classify_prefec_ber(&self, pre_fec_ber_e12: u64) -> PhotonicEscalationLevel {
        if pre_fec_ber_e12 >= self.prefec_ber_l3_ring6_threshold_e12 {
            PhotonicEscalationLevel::L3Ring6Quarantine
        } else if pre_fec_ber_e12 >= self.prefec_ber_l2_threshold_e12 {
            PhotonicEscalationLevel::L2Degraded
        } else {
            PhotonicEscalationLevel::Nominal
        }
    }
}

/// Erros fail-closed do contrato de telemetria gNMI, network tap e tripwire `PHOT-I12`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PhotonicEvidenceError {
    #[error("política de verificação fotônica inválida: {0}")]
    InvalidPolicy(String),

    #[error("telemetria gNMI ausente no provedor fotônico (fail-closed)")]
    MissingTelemetry,

    #[error(
        "telemetria gNMI obsoleta: observed_at_ms={observed_at_ms}, now_ms={now_ms}, age_ms={age_ms} > max_staleness_ms={max_staleness_ms}"
    )]
    StaleTelemetry {
        observed_at_ms: u64,
        now_ms: u64,
        age_ms: u64,
        max_staleness_ms: u64,
    },

    #[error(
        "timestamp de telemetria gNMI no futuro (fail-closed): observed_at_ms={observed_at_ms} > now_ms={now_ms}"
    )]
    FutureTimestampSkew { observed_at_ms: u64, now_ms: u64 },

    #[error("intervalo de amostragem gNMI inválido (zero)")]
    InvalidPollInterval,

    #[error("fingerprint de I/O via network tap ausente ou zerado")]
    ZeroIoFingerprint,

    #[error("divergência de fingerprint de I/O via network tap: esperado={expected}, observado={observed}")]
    IoFingerprintMismatch {
        expected: Digest32,
        observed: Digest32,
    },

    #[error(
        "tripwire pre-FEC BER (PHOT-I12) acionado: level={level:?}, pre_fec_ber_e12={pre_fec_ber_e12} >= threshold_e12={threshold_e12}"
    )]
    PreFecBerTripwireTriggered {
        level: PhotonicEscalationLevel,
        pre_fec_ber_e12: u64,
        threshold_e12: u64,
    },

    #[error("coletor de telemetria fotônica indisponível (fail-closed): {0}")]
    CollectorUnavailable(String),
}

/// Snapshot imutável de telemetria gNMI (100 ms) e fingerprint de I/O capturado via network tap.
///
/// Todos os campos são inteiros ou digests fixos (`Digest32`) para garantir determinismo
/// criptográfico (`CanonicalEncode`) e transferência lock-free entre coletor e consumidor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhotonicTelemetrySnapshot {
    /// Sequência monotônica atribuída ao snapshot pelo coletor.
    pub sequence: u64,
    /// Hash BLAKE3 canônico do identificador da porta óptica / transceptor CPO.
    pub port_id_hash: Digest32,
    /// Instante de observação da amostra gNMI em milissegundos.
    pub observed_at_ms: u64,
    /// Cadência nominal de amostragem gNMI em milissegundos (padrão `100 ms`).
    pub poll_interval_ms: u64,
    /// Potência óptica de transmissão em milidBm (`dBm * 1000`).
    pub tx_power_dbm_milli: i32,
    /// Potência óptica de recepção em milidBm (`dBm * 1000`).
    pub rx_power_dbm_milli: i32,
    /// Temperatura do módulo óptico em miligraus Celsius (`°C * 1000`).
    pub temperature_mc: i32,
    /// Taxa de erro de bit pré-FEC (`pre-FEC BER`) em ponto fixo escalada por `10^12` (`PHOT-I12`).
    pub pre_fec_ber_e12: u64,
    /// Digest BLAKE3 do fluxo observado pelo network tap de I/O.
    pub io_fingerprint: Digest32,
}

impl CanonicalEncode for PhotonicTelemetrySnapshot {
    const DOMAIN_OBJECT: &'static [u8] = PHOTONIC_SNAPSHOT_DOMAIN;

    fn unsigned_projection(&self) -> Value {
        json!({
            "sequence": self.sequence,
            "port_id_hash": self.port_id_hash.to_hex(),
            "observed_at_ms": self.observed_at_ms,
            "poll_interval_ms": self.poll_interval_ms,
            "tx_power_dbm_milli": self.tx_power_dbm_milli,
            "rx_power_dbm_milli": self.rx_power_dbm_milli,
            "temperature_mc": self.temperature_mc,
            "pre_fec_ber_e12": self.pre_fec_ber_e12,
            "io_fingerprint": self.io_fingerprint.to_hex(),
        })
    }
}

impl PhotonicTelemetrySnapshot {
    /// Deriva o digest canônico de um identificador textual de porta óptica (ex.: `"cpo-0/eth0"`).
    pub fn hash_port_id(port_id: &str) -> Digest32 {
        Digest32::blake3(b"AKG:PHOTONIC:PORT:ID:v1\0", port_id.as_bytes())
    }

    /// Verifica validade estrutural e frescor temporal do snapshot de forma fail-closed.
    pub fn validate_freshness(
        &self,
        now_ms: u64,
        policy: &PhotonicVerificationPolicy,
    ) -> Result<(), PhotonicEvidenceError> {
        policy.validate()?;
        if self.poll_interval_ms == 0 {
            return Err(PhotonicEvidenceError::InvalidPollInterval);
        }
        if self.observed_at_ms > now_ms {
            return Err(PhotonicEvidenceError::FutureTimestampSkew {
                observed_at_ms: self.observed_at_ms,
                now_ms,
            });
        }
        let age_ms = now_ms - self.observed_at_ms;
        if age_ms > policy.max_staleness_ms {
            return Err(PhotonicEvidenceError::StaleTelemetry {
                observed_at_ms: self.observed_at_ms,
                now_ms,
                age_ms,
                max_staleness_ms: policy.max_staleness_ms,
            });
        }
        Ok(())
    }

    /// Reconcilia o fingerprint de I/O do network tap contra o digest esperado (fail-closed).
    pub fn verify_io_fingerprint(
        &self,
        expected_io_fingerprint: Digest32,
    ) -> Result<(), PhotonicEvidenceError> {
        if expected_io_fingerprint == Digest32::ZERO || self.io_fingerprint == Digest32::ZERO {
            return Err(PhotonicEvidenceError::ZeroIoFingerprint);
        }
        if self.io_fingerprint != expected_io_fingerprint {
            return Err(PhotonicEvidenceError::IoFingerprintMismatch {
                expected: expected_io_fingerprint,
                observed: self.io_fingerprint,
            });
        }
        Ok(())
    }

    /// Avalia o tripwire `pre-FEC BER` (`PHOT-I12`) retornando erro tipado quando há escalonamento.
    pub fn check_prefec_ber_tripwire(
        &self,
        policy: &PhotonicVerificationPolicy,
    ) -> Result<(), PhotonicEvidenceError> {
        policy.validate()?;
        match policy.classify_prefec_ber(self.pre_fec_ber_e12) {
            PhotonicEscalationLevel::Nominal => Ok(()),
            PhotonicEscalationLevel::L2Degraded => {
                Err(PhotonicEvidenceError::PreFecBerTripwireTriggered {
                    level: PhotonicEscalationLevel::L2Degraded,
                    pre_fec_ber_e12: self.pre_fec_ber_e12,
                    threshold_e12: policy.prefec_ber_l2_threshold_e12,
                })
            }
            PhotonicEscalationLevel::L3Ring6Quarantine => {
                Err(PhotonicEvidenceError::PreFecBerTripwireTriggered {
                    level: PhotonicEscalationLevel::L3Ring6Quarantine,
                    pre_fec_ber_e12: self.pre_fec_ber_e12,
                    threshold_e12: policy.prefec_ber_l3_ring6_threshold_e12,
                })
            }
        }
    }

    /// Converte o snapshot em um [`EvidenceEnvelope`] canônico pronto para ancoragem em `MmrLog`.
    pub fn to_evidence_envelope(
        &self,
        kind: &str,
        subject: Digest32,
        policy_digest: Option<Digest32>,
        causal_parents: Vec<Digest32>,
    ) -> EvidenceEnvelope {
        let payload_digest = self.object_digest();
        let record_domain = if kind == PHOTONIC_TRIPWIRE_ENVELOPE_KIND {
            PHOTONIC_TRIPWIRE_RECORD_DOMAIN
        } else {
            PHOTONIC_EVIDENCE_RECORD_DOMAIN
        };
        let mut record_input = Vec::with_capacity(kind.len() + 32 * (3 + causal_parents.len()));
        record_input.extend_from_slice(kind.as_bytes());
        record_input.extend_from_slice(subject.as_bytes());
        record_input.extend_from_slice(payload_digest.as_bytes());
        if let Some(pd) = policy_digest {
            record_input.extend_from_slice(pd.as_bytes());
        }
        for parent in &causal_parents {
            record_input.extend_from_slice(parent.as_bytes());
        }
        let record_hash = Digest32::blake3(record_domain, &record_input);
        EvidenceEnvelope {
            record_hash,
            kind: kind.to_owned(),
            subject,
            payload_digest,
            policy_digest,
            causal_parents,
        }
    }
}

/// Contrato síncrono lock-free de leitura de telemetria fotônica consumido pelo kernel.
///
/// Implementações concretas (como o buffer lock-free alimentado pelo coletor gNMI de 100 ms)
/// não devem bloquear o hot path de finalização e devem falhar fechado em caso de indisponibilidade.
pub trait PhotonicEvidenceProvider: Send + Sync {
    /// Retorna o snapshot imutável mais recente publicado pelo coletor gNMI/network tap.
    ///
    /// Retorna `Ok(None)` quando nenhum snapshot foi publicado ainda, ou `Err(_)` quando o
    /// coletor se encontra em estado degradado/indisponível.
    fn latest_snapshot(&self) -> Result<Option<PhotonicTelemetrySnapshot>, PhotonicEvidenceError>;

    /// Indica se o provedor está saudável para emissão de evidência fotônica.
    fn is_healthy(&self) -> bool;
}

/// Provedor fail-closed padrão utilizado quando nenhum coletor gNMI foi acoplado.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailablePhotonicProvider;

impl PhotonicEvidenceProvider for UnavailablePhotonicProvider {
    fn latest_snapshot(&self) -> Result<Option<PhotonicTelemetrySnapshot>, PhotonicEvidenceError> {
        Ok(None)
    }

    fn is_healthy(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_snapshot(
        observed_at_ms: u64,
        pre_fec_ber_e12: u64,
        io_tag: &[u8],
    ) -> PhotonicTelemetrySnapshot {
        PhotonicTelemetrySnapshot {
            sequence: 1,
            port_id_hash: PhotonicTelemetrySnapshot::hash_port_id("cpo-0/port-1"),
            observed_at_ms,
            poll_interval_ms: DEFAULT_GNMI_POLL_INTERVAL_MS,
            tx_power_dbm_milli: -1_200,
            rx_power_dbm_milli: -2_400,
            temperature_mc: 42_500,
            pre_fec_ber_e12,
            io_fingerprint: Digest32::blake3(b"TEST:TAP:IO:v1\0", io_tag),
        }
    }

    #[test]
    fn unavailable_provider_fails_closed_without_snapshot() {
        let provider = UnavailablePhotonicProvider;
        assert!(!provider.is_healthy());
        assert_eq!(provider.latest_snapshot(), Ok(None));
    }

    #[test]
    fn stale_and_future_snapshots_are_rejected_fail_closed() {
        let policy = PhotonicVerificationPolicy::default();
        let stale = sample_snapshot(1_000, 1_000_000, b"frame-1");
        let err = stale
            .validate_freshness(1_000 + policy.max_staleness_ms + 1, &policy)
            .expect_err("snapshot obsoleto deve ser rejeitado");
        assert!(matches!(err, PhotonicEvidenceError::StaleTelemetry { .. }));

        let future = sample_snapshot(5_000, 1_000_000, b"frame-2");
        let skew_err = future
            .validate_freshness(4_999, &policy)
            .expect_err("timestamp futuro deve ser rejeitado");
        assert!(matches!(
            skew_err,
            PhotonicEvidenceError::FutureTimestampSkew { .. }
        ));
    }

    #[test]
    fn io_fingerprint_mismatch_and_zero_are_rejected_fail_closed() {
        let snap = sample_snapshot(1_000, 1_000_000, b"observed-io");
        let expected = Digest32::blake3(b"TEST:TAP:IO:v1\0", b"expected-io");
        let err = snap
            .verify_io_fingerprint(expected)
            .expect_err("fingerprint divergente deve ser rejeitado");
        assert!(matches!(
            err,
            PhotonicEvidenceError::IoFingerprintMismatch { .. }
        ));

        let zero_err = snap
            .verify_io_fingerprint(Digest32::ZERO)
            .expect_err("fingerprint zerado deve ser rejeitado");
        assert_eq!(zero_err, PhotonicEvidenceError::ZeroIoFingerprint);
    }

    #[test]
    fn prefec_ber_tripwire_classifies_l2_and_l3_ring6_escalations() {
        let policy = PhotonicVerificationPolicy::default();

        let l2_snap = sample_snapshot(1_000, DEFAULT_PREFEC_BER_L2_THRESHOLD_E12, b"io");
        let l2_err = l2_snap
            .check_prefec_ber_tripwire(&policy)
            .expect_err("pre-FEC BER >= limiar L2 deve disparar tripwire");
        assert_eq!(
            l2_err,
            PhotonicEvidenceError::PreFecBerTripwireTriggered {
                level: PhotonicEscalationLevel::L2Degraded,
                pre_fec_ber_e12: DEFAULT_PREFEC_BER_L2_THRESHOLD_E12,
                threshold_e12: DEFAULT_PREFEC_BER_L2_THRESHOLD_E12,
            }
        );
        assert_eq!(
            PhotonicEscalationLevel::L2Degraded.escalation_targets(),
            &["L2"]
        );

        let l3_snap = sample_snapshot(1_000, DEFAULT_PREFEC_BER_L3_RING6_THRESHOLD_E12, b"io");
        let l3_err = l3_snap
            .check_prefec_ber_tripwire(&policy)
            .expect_err("pre-FEC BER >= limiar L3/Ring6 deve disparar tripwire crítico");
        assert_eq!(
            l3_err,
            PhotonicEvidenceError::PreFecBerTripwireTriggered {
                level: PhotonicEscalationLevel::L3Ring6Quarantine,
                pre_fec_ber_e12: DEFAULT_PREFEC_BER_L3_RING6_THRESHOLD_E12,
                threshold_e12: DEFAULT_PREFEC_BER_L3_RING6_THRESHOLD_E12,
            }
        );
        assert_eq!(
            PhotonicEscalationLevel::L3Ring6Quarantine.escalation_targets(),
            &["L2", "L3", "Ring6"]
        );
    }

    #[test]
    fn snapshot_converts_deterministically_to_evidence_envelope() {
        let snap = sample_snapshot(1_000, 1_000_000, b"io-valid");
        let subject = Digest32::blake3(b"TEST:SUBJECT\0", b"tx-1");
        let env1 =
            snap.to_evidence_envelope(PHOTONIC_EVIDENCE_ENVELOPE_KIND, subject, None, vec![]);
        let env2 =
            snap.to_evidence_envelope(PHOTONIC_EVIDENCE_ENVELOPE_KIND, subject, None, vec![]);
        assert_eq!(env1, env2);
        assert_eq!(env1.kind, PHOTONIC_EVIDENCE_ENVELOPE_KIND);
        assert_eq!(env1.subject, subject);
        assert_eq!(env1.payload_digest, snap.object_digest());
    }
}

//! Contrato de evidência fotônica fail-closed (V1/H5 + Ring 6, `PHOT-I12`).
//!
//! Define os tipos canônicos para amostragem de telemetria gNMI (janela `<= 100 ms`),
//! reconciliação de fingerprint de E/S óptico via network tap, tripwire de degradação
//! `pre-FEC BER` (`> 1 década/dia` -> escalonamento `L2`/`L3` em Ring 6) e geração
//! determinística de [`EvidenceEnvelope`] para ancoragem em log MMR V1/H5.

use crate::canonical;
use crate::evidence::EvidenceEnvelope;
use crate::Digest32;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fmt;

/// Código de rejeição fail-closed quando a telemetria gNMI está ausente, expirada ou fora da janela de 100 ms.
pub const REJECTED_TELEMETRY_MISSING: &str = "REJECTED_TELEMETRY_MISSING";

/// Código de rejeição fail-closed quando o fingerprint óptico de E/S diverge ou está ausente.
pub const REJECTED_FINGERPRINT_MISMATCH: &str = "REJECTED_FINGERPRINT_MISMATCH";

/// Código de rejeição fail-closed quando o tripwire `pre-FEC BER` detecta degradação `> 1 década/dia`.
pub const REJECTED_LINK_DEGRADATION: &str = "REJECTED_LINK_DEGRADATION";

/// Janela máxima permitida (em milissegundos) para amostragem de telemetria gNMI.
pub const MAX_GNMI_WINDOW_MS: u64 = 100;

/// Idade máxima permitida (em nanossegundos) entre `sampled_at_ns` e o instante de efetivação (100 ms).
pub const MAX_GNMI_AGE_NS: u64 = MAX_GNMI_WINDOW_MS * 1_000_000;

/// Limiar de razão `pre_fec_ber / baseline_ber` para escalonamento `L2` (`> 1 década/dia`).
pub const PRE_FEC_BER_L2_RATIO: f64 = 10.0;

/// Limiar de razão `pre_fec_ber / baseline_ber` para escalonamento `L3` (`> 2 décadas/dia`).
pub const PRE_FEC_BER_L3_RATIO: f64 = 100.0;

/// Tipo canônico de [`EvidenceEnvelope`] para efetivação fotônica reconciliada em V1/H5.
pub const PHOTONIC_FINALITY_EVIDENCE_KIND: &str = "arkhe.photonic.finality/1";

/// Tipo canônico de [`EvidenceEnvelope`] para evento de escalonamento Ring 6 (`L2`/`L3`).
pub const PHOTONIC_RING6_ESCALATION_KIND: &str = "arkhe.photonic.ring6-escalation/1";

const DOMAIN_PHOTONIC_PAYLOAD: &[u8] = b"AKG:PHOTONIC:EVIDENCE:PAYLOAD:v1\0";
const DOMAIN_PHOTONIC_ENVELOPE: &[u8] = b"AKG:PHOTONIC:EVIDENCE:ENVELOPE:v1\0";
const DOMAIN_PHOTONIC_ESCALATION_PAYLOAD: &[u8] = b"AKG:PHOTONIC:RING6:ESCALATION:v1\0";

/// Amostra de telemetria gNMI do enlace óptico com janela máxima obrigatória de 100 ms.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GnmiTelemetrySample {
    /// Janela de agregação da amostra gNMI em milissegundos (deve satisfazer `1..=100`).
    pub window_ms: u64,
    /// Taxa de erro de bit pré-FEC medida no enlace óptico (`pre-FEC BER`).
    pub pre_fec_ber: f64,
    /// Taxa de erro de bit pré-FEC de linha de base (`baseline_ber > 0.0`).
    pub baseline_ber: f64,
    /// Carimbo de tempo monotônico/UTC da coleta em nanossegundos.
    pub sampled_at_ns: u64,
}

impl GnmiTelemetrySample {
    /// Valida de forma fail-closed se a amostra possui janela `<= 100 ms`, frescor `<= 100 ms`
    /// em relação a `now_ns` e valores finitos válidos de `pre_fec_ber` e `baseline_ber`.
    pub fn validate_freshness(&self, now_ns: u64) -> Result<(), PhotonicRejection> {
        if self.window_ms == 0 || self.window_ms > MAX_GNMI_WINDOW_MS {
            return Err(PhotonicRejection::telemetry_missing(format!(
                "janela gNMI inválida: {} ms (esperado 1..={} ms)",
                self.window_ms, MAX_GNMI_WINDOW_MS
            )));
        }
        if self.sampled_at_ns > now_ns {
            return Err(PhotonicRejection::telemetry_missing(format!(
                "amostra gNMI com timestamp futuro: sampled_at_ns={} > now_ns={}",
                self.sampled_at_ns, now_ns
            )));
        }
        let age_ns = now_ns.saturating_sub(self.sampled_at_ns);
        if age_ns > MAX_GNMI_AGE_NS {
            return Err(PhotonicRejection::telemetry_missing(format!(
                "telemetria gNMI expirada: idade {} ns excede {} ns (100 ms)",
                age_ns, MAX_GNMI_AGE_NS
            )));
        }
        if !self.pre_fec_ber.is_finite() || self.pre_fec_ber < 0.0 {
            return Err(PhotonicRejection::telemetry_missing(
                "pre_fec_ber inválido (não finito ou negativo)",
            ));
        }
        if !self.baseline_ber.is_finite() || self.baseline_ber <= 0.0 {
            return Err(PhotonicRejection::telemetry_missing(
                "baseline_ber inválido (não finito ou <= 0.0)",
            ));
        }
        Ok(())
    }

    /// Calcula a degradação em décadas (`log10(pre_fec_ber / baseline_ber)`) e determina
    /// se o tripwire `pre-FEC BER` (`PHOT-I12`) dispara escalonamento `L2` ou `L3` em Ring 6.
    ///
    /// Retorna `Ok(None)` quando a degradação é `<= 1 década/dia`.
    /// Retorna `Ok(Some((level, decades)))` quando a degradação excede `1 década/dia`.
    pub fn evaluate_prefec_ber_tripwire(
        &self,
    ) -> Result<Option<(Ring6EscalationLevel, f64)>, PhotonicRejection> {
        if !self.pre_fec_ber.is_finite()
            || self.pre_fec_ber < 0.0
            || !self.baseline_ber.is_finite()
            || self.baseline_ber <= 0.0
        {
            return Err(PhotonicRejection::telemetry_missing(
                "métricas pre-FEC BER inválidas para avaliação do tripwire",
            ));
        }
        let ratio = self.pre_fec_ber / self.baseline_ber;
        if ratio <= 0.0 {
            return Ok(None);
        }
        let decades = ratio.log10();
        const BOUNDARY_EPS: f64 = 1e-12;
        if decades > 2.0 + BOUNDARY_EPS {
            Ok(Some((Ring6EscalationLevel::L3, decades)))
        } else if decades > 1.0 + BOUNDARY_EPS {
            Ok(Some((Ring6EscalationLevel::L2, decades)))
        } else {
            Ok(None)
        }
    }
}

/// Fingerprint de E/S óptico observado via network tap para reconciliação com o recibo de efetivação.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpticalIoFingerprint {
    /// Identificador do network tap óptico que capturou o tráfego de egresso.
    pub tap_id: String,
    /// Digest BLAKE3 do tráfego de egresso observado fisicamente no tap óptico.
    pub egress_digest: Digest32,
    /// Digest BLAKE3 do recibo de efetivação associado ao tráfego reconciliado.
    pub receipt_digest: Digest32,
}

impl OpticalIoFingerprint {
    /// Verifica de forma fail-closed se o fingerprint capturado no tap óptico reconcilia
    /// exatamente com o `expected_egress_digest` e `expected_receipt_digest` autorizados.
    pub fn verify_reconciliation(
        &self,
        expected_egress_digest: Digest32,
        expected_receipt_digest: Digest32,
    ) -> Result<(), PhotonicRejection> {
        if self.tap_id.trim().is_empty() {
            return Err(PhotonicRejection::fingerprint_mismatch(
                "tap_id vazio no fingerprint de E/S óptico",
            ));
        }
        if self.egress_digest == Digest32::ZERO || self.receipt_digest == Digest32::ZERO {
            return Err(PhotonicRejection::fingerprint_mismatch(
                "digests zerados não são aceitos na reconciliação óptica",
            ));
        }
        if self.egress_digest != expected_egress_digest {
            return Err(PhotonicRejection::fingerprint_mismatch(format!(
                "divergência de egress_digest no tap {}: esperado {}, observado {}",
                self.tap_id, expected_egress_digest, self.egress_digest
            )));
        }
        if self.receipt_digest != expected_receipt_digest {
            return Err(PhotonicRejection::fingerprint_mismatch(format!(
                "divergência de receipt_digest no tap {}: esperado {}, observado {}",
                self.tap_id, expected_receipt_digest, self.receipt_digest
            )));
        }
        Ok(())
    }
}

/// Nível de escalonamento emitido em Ring 6 quando o tripwire `pre-FEC BER` é disparado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ring6EscalationLevel {
    /// Degradação superior a 1 década/dia e até 2 décadas/dia (`10x < ratio <= 100x`).
    L2,
    /// Degradação severa superior a 2 décadas/dia (`ratio > 100x`).
    L3,
}

/// Evento estruturado de escalonamento em Ring 6 emitido pelo tripwire `pre-FEC BER`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ring6EscalationEvent {
    /// Nível de escalonamento (`L2` ou `L3`).
    pub level: Ring6EscalationLevel,
    /// Código determinístico de rejeição (`REJECTED_LINK_DEGRADATION`).
    pub reason_code: String,
    /// Sujeito (digest da operação/enlace) associado ao evento.
    pub subject: Digest32,
    /// Valor de `pre-FEC BER` observado.
    pub pre_fec_ber: f64,
    /// Valor de `baseline_ber` de referência.
    pub baseline_ber: f64,
    /// Degradação observada em décadas (`log10(pre_fec_ber / baseline_ber)`).
    pub degradation_decades: f64,
    /// Timestamp da amostra gNMI que disparou o escalonamento.
    pub sampled_at_ns: u64,
}

/// Rejeição fail-closed da camada de evidência fotônica com código canônico determinístico.
#[derive(Debug, Clone, PartialEq)]
pub struct PhotonicRejection {
    /// Código canônico (`REJECTED_TELEMETRY_MISSING`, `REJECTED_FINGERPRINT_MISMATCH` ou `REJECTED_LINK_DEGRADATION`).
    pub code: &'static str,
    /// Detalhe diagnóstico da rejeição.
    pub detail: String,
    /// Evento de escalonamento Ring 6 associado, quando aplicável (`REJECTED_LINK_DEGRADATION`).
    pub escalation: Option<Box<Ring6EscalationEvent>>,
}

impl PhotonicRejection {
    /// Constrói uma rejeição `REJECTED_TELEMETRY_MISSING`.
    pub fn telemetry_missing(detail: impl Into<String>) -> Self {
        Self {
            code: REJECTED_TELEMETRY_MISSING,
            detail: detail.into(),
            escalation: None,
        }
    }

    /// Constrói uma rejeição `REJECTED_FINGERPRINT_MISMATCH`.
    pub fn fingerprint_mismatch(detail: impl Into<String>) -> Self {
        Self {
            code: REJECTED_FINGERPRINT_MISMATCH,
            detail: detail.into(),
            escalation: None,
        }
    }

    /// Constrói uma rejeição `REJECTED_LINK_DEGRADATION` acompanhada do evento Ring 6.
    pub fn link_degradation(detail: impl Into<String>, escalation: Ring6EscalationEvent) -> Self {
        Self {
            code: REJECTED_LINK_DEGRADATION,
            detail: detail.into(),
            escalation: Some(Box::new(escalation)),
        }
    }
}

impl fmt::Display for PhotonicRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for PhotonicRejection {}

/// Provedor de evidências fotônicas (telemetria gNMI 100 ms e fingerprint óptico via network tap).
///
/// Qualquer ausência (`Ok(None)`) ou erro de transporte (`Err`) deve ser tratado de forma
/// estritamente fail-closed pelo consumidor (`PhotonicFinalitySink`).
#[async_trait]
pub trait PhotonicEvidenceProvider: Send + Sync {
    /// Recupera a amostra mais recente de telemetria gNMI para o sujeito/enlace informado.
    async fn latest_gnmi_sample(
        &self,
        subject: Digest32,
    ) -> Result<Option<GnmiTelemetrySample>, String>;

    /// Recupera o fingerprint de E/S capturado no network tap óptico para reconciliação com `receipt_digest`.
    async fn io_fingerprint(
        &self,
        subject: Digest32,
        receipt_digest: Digest32,
    ) -> Result<Option<OpticalIoFingerprint>, String>;
}

/// Constrói um [`EvidenceEnvelope`] canônico para uma efetivação fotônica reconciliada,
/// pronto para ancoragem encadeada no log MMR V1/H5.
pub fn build_photonic_finality_envelope(
    subject: Digest32,
    sample: &GnmiTelemetrySample,
    fingerprint: &OpticalIoFingerprint,
    policy_digest: Option<Digest32>,
    causal_parents: Vec<Digest32>,
) -> EvidenceEnvelope {
    let payload_bytes = canonical::encode_value(&json!({
        "gnmi": {
            "window_ms": sample.window_ms,
            "pre_fec_ber_bits": sample.pre_fec_ber.to_bits(),
            "baseline_ber_bits": sample.baseline_ber.to_bits(),
            "sampled_at_ns": sample.sampled_at_ns,
        },
        "io_fingerprint": {
            "tap_id": fingerprint.tap_id,
            "egress_digest": fingerprint.egress_digest.to_hex(),
            "receipt_digest": fingerprint.receipt_digest.to_hex(),
        },
    }));
    let payload_digest = Digest32::blake3(DOMAIN_PHOTONIC_PAYLOAD, &payload_bytes);
    build_canonical_envelope(
        PHOTONIC_FINALITY_EVIDENCE_KIND,
        subject,
        payload_digest,
        policy_digest,
        causal_parents,
    )
}

/// Constrói um [`EvidenceEnvelope`] canônico para um evento de escalonamento Ring 6 (`L2`/`L3`),
/// garantindo trilha imutável no log MMR V1/H5 quando o tripwire `pre-FEC BER` dispara.
pub fn build_ring6_escalation_envelope(
    event: &Ring6EscalationEvent,
    policy_digest: Option<Digest32>,
    causal_parents: Vec<Digest32>,
) -> EvidenceEnvelope {
    let payload_bytes = canonical::encode_value(&json!({
        "level": event.level,
        "reason_code": event.reason_code,
        "subject": event.subject.to_hex(),
        "pre_fec_ber_bits": event.pre_fec_ber.to_bits(),
        "baseline_ber_bits": event.baseline_ber.to_bits(),
        "degradation_decades_bits": event.degradation_decades.to_bits(),
        "sampled_at_ns": event.sampled_at_ns,
    }));
    let payload_digest = Digest32::blake3(DOMAIN_PHOTONIC_ESCALATION_PAYLOAD, &payload_bytes);
    build_canonical_envelope(
        PHOTONIC_RING6_ESCALATION_KIND,
        event.subject,
        payload_digest,
        policy_digest,
        causal_parents,
    )
}

fn build_canonical_envelope(
    kind: &str,
    subject: Digest32,
    payload_digest: Digest32,
    policy_digest: Option<Digest32>,
    causal_parents: Vec<Digest32>,
) -> EvidenceEnvelope {
    let parents_hex: Vec<String> = causal_parents.iter().map(Digest32::to_hex).collect();
    let envelope_bytes = canonical::encode_value(&json!({
        "kind": kind,
        "subject": subject.to_hex(),
        "payload_digest": payload_digest.to_hex(),
        "policy_digest": policy_digest.map(|d| d.to_hex()),
        "causal_parents": parents_hex,
    }));
    let record_hash = Digest32::blake3(DOMAIN_PHOTONIC_ENVELOPE, &envelope_bytes);
    EvidenceEnvelope {
        record_hash,
        kind: kind.to_string(),
        subject,
        payload_digest,
        policy_digest,
        causal_parents,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gnmi_window_and_freshness_enforce_100ms_fail_closed() {
        let now_ns = 1_000_000_000u64;
        let valid = GnmiTelemetrySample {
            window_ms: 100,
            pre_fec_ber: 1e-6,
            baseline_ber: 1e-6,
            sampled_at_ns: now_ns - 100_000_000,
        };
        assert!(valid.validate_freshness(now_ns).is_ok());

        let oversized_window = GnmiTelemetrySample {
            window_ms: 101,
            ..valid.clone()
        };
        assert_eq!(
            oversized_window
                .validate_freshness(now_ns)
                .unwrap_err()
                .code,
            REJECTED_TELEMETRY_MISSING
        );

        let zero_window = GnmiTelemetrySample {
            window_ms: 0,
            ..valid.clone()
        };
        assert_eq!(
            zero_window.validate_freshness(now_ns).unwrap_err().code,
            REJECTED_TELEMETRY_MISSING
        );

        let stale = GnmiTelemetrySample {
            sampled_at_ns: now_ns - 100_000_001,
            ..valid.clone()
        };
        assert_eq!(
            stale.validate_freshness(now_ns).unwrap_err().code,
            REJECTED_TELEMETRY_MISSING
        );

        let future = GnmiTelemetrySample {
            sampled_at_ns: now_ns + 1,
            ..valid
        };
        assert_eq!(
            future.validate_freshness(now_ns).unwrap_err().code,
            REJECTED_TELEMETRY_MISSING
        );
    }

    #[test]
    fn prefec_ber_tripwire_classifies_nominal_l2_and_l3() {
        let nominal = GnmiTelemetrySample {
            window_ms: 50,
            pre_fec_ber: 1e-5, // exatamente 1 década (10x) -> ainda no limite
            baseline_ber: 1e-6,
            sampled_at_ns: 1_000,
        };
        assert_eq!(nominal.evaluate_prefec_ber_tripwire().unwrap(), None);

        let l2 = GnmiTelemetrySample {
            pre_fec_ber: 1.5e-5, // > 1 década/dia (15x) -> L2
            ..nominal.clone()
        };
        let (level, decades) = l2.evaluate_prefec_ber_tripwire().unwrap().unwrap();
        assert_eq!(level, Ring6EscalationLevel::L2);
        assert!(decades > 1.0 && decades <= 2.0);

        let l3 = GnmiTelemetrySample {
            pre_fec_ber: 2e-4, // > 2 décadas/dia (200x) -> L3
            ..nominal
        };
        let (level, decades) = l3.evaluate_prefec_ber_tripwire().unwrap().unwrap();
        assert_eq!(level, Ring6EscalationLevel::L3);
        assert!(decades > 2.0);
    }

    #[test]
    fn optical_io_fingerprint_reconciliation_rejects_mismatch() {
        let egress = Digest32::blake3(b"test-egress", b"payload-a");
        let receipt = Digest32::blake3(b"test-receipt", b"receipt-a");
        let other = Digest32::blake3(b"test-egress", b"payload-b");

        let fp = OpticalIoFingerprint {
            tap_id: "tap-sp-01".to_string(),
            egress_digest: egress,
            receipt_digest: receipt,
        };
        assert!(fp.verify_reconciliation(egress, receipt).is_ok());

        assert_eq!(
            fp.verify_reconciliation(other, receipt).unwrap_err().code,
            REJECTED_FINGERPRINT_MISMATCH
        );
        assert_eq!(
            fp.verify_reconciliation(egress, other).unwrap_err().code,
            REJECTED_FINGERPRINT_MISMATCH
        );

        let empty_tap = OpticalIoFingerprint {
            tap_id: "   ".to_string(),
            ..fp
        };
        assert_eq!(
            empty_tap
                .verify_reconciliation(egress, receipt)
                .unwrap_err()
                .code,
            REJECTED_FINGERPRINT_MISMATCH
        );
    }

    #[test]
    fn photonic_evidence_envelope_is_deterministic_and_chained() {
        let subject = Digest32::blake3(b"subject", b"link-01");
        let policy = Digest32::blake3(b"policy", b"phot-i12");
        let parent = Digest32::blake3(b"parent", b"prev-record");
        let sample = GnmiTelemetrySample {
            window_ms: 80,
            pre_fec_ber: 2e-6,
            baseline_ber: 1e-6,
            sampled_at_ns: 500_000_000,
        };
        let fp = OpticalIoFingerprint {
            tap_id: "tap-rj-02".to_string(),
            egress_digest: Digest32::blake3(b"egress", b"frame-1"),
            receipt_digest: Digest32::blake3(b"receipt", b"rcpt-1"),
        };

        let env_a =
            build_photonic_finality_envelope(subject, &sample, &fp, Some(policy), vec![parent]);
        let env_b =
            build_photonic_finality_envelope(subject, &sample, &fp, Some(policy), vec![parent]);
        assert_eq!(env_a, env_b);
        assert_eq!(env_a.kind, PHOTONIC_FINALITY_EVIDENCE_KIND);
        assert_eq!(env_a.causal_parents, vec![parent]);
    }
}

//! Contrato operacional de envelope de recursos (`WorkerResourceEnvelope`) para
//! o worker determinístico `arkhe-eval-worker`.
//!
//! Define limites explícitos de memória residente (RSS) e deadline por caso e
//! por suíte, com erro tipado [`ResourceEnvelopeError`] e serialização
//! estruturada para abortamento fail-closed antes de OOM.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt;
use std::time::Duration;

/// Código de erro estruturado emitido em abortamento fail-closed por violação do envelope.
pub const RESOURCE_ENVELOPE_EXCEEDED_CODE: &str = "RESOURCE_ENVELOPE_EXCEEDED";

/// Código de erro estruturado para configuração inválida do envelope de recursos.
pub const INVALID_RESOURCE_ENVELOPE_CODE: &str = "INVALID_RESOURCE_ENVELOPE";

/// Código de erro estruturado quando a telemetria de RSS do sistema operacional está indisponível.
pub const RESOURCE_ENVELOPE_UNAVAILABLE_CODE: &str = "RESOURCE_ENVELOPE_UNAVAILABLE";

/// Limite padrão de memória residente (RSS): 1 GiB.
pub const DEFAULT_MAX_RSS_BYTES: u64 = 1024 * 1024 * 1024;

/// Limite padrão de duração por caso de avaliação: 30 segundos.
pub const DEFAULT_MAX_CASE_DURATION_MS: u64 = 30_000;

/// Limite padrão de duração total por suíte de avaliação: 5 minutos.
pub const DEFAULT_MAX_SUITE_DURATION_MS: u64 = 300_000;

/// Envelope operacional explícito de recursos do `arkhe-eval-worker`.
///
/// Substitui timeouts implícitos ou ausentes por limites verificáveis de
/// memória residente (RSS) e deadline por caso e por suíte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerResourceEnvelope {
    /// Limite máximo de memória residente (RSS) em bytes.
    pub max_rss_bytes: u64,
    /// Deadline máximo por caso individual em milissegundos.
    pub max_case_duration_ms: u64,
    /// Deadline máximo acumulado da suíte inteira em milissegundos.
    pub max_suite_duration_ms: u64,
}

impl Default for WorkerResourceEnvelope {
    fn default() -> Self {
        Self {
            max_rss_bytes: DEFAULT_MAX_RSS_BYTES,
            max_case_duration_ms: DEFAULT_MAX_CASE_DURATION_MS,
            max_suite_duration_ms: DEFAULT_MAX_SUITE_DURATION_MS,
        }
    }
}

impl WorkerResourceEnvelope {
    /// Valida de forma fail-closed que todos os limites do envelope são estritamente positivos.
    pub fn validate(&self) -> Result<(), ResourceEnvelopeError> {
        if self.max_rss_bytes == 0 {
            return Err(ResourceEnvelopeError::InvalidLimit {
                field: "max_rss_bytes".into(),
                reason: "limite de RSS deve ser maior que zero".into(),
            });
        }
        if self.max_case_duration_ms == 0 {
            return Err(ResourceEnvelopeError::InvalidLimit {
                field: "max_case_duration_ms".into(),
                reason: "deadline por caso deve ser maior que zero".into(),
            });
        }
        if self.max_suite_duration_ms == 0 {
            return Err(ResourceEnvelopeError::InvalidLimit {
                field: "max_suite_duration_ms".into(),
                reason: "deadline por suíte deve ser maior que zero".into(),
            });
        }
        Ok(())
    }

    /// Verifica se o RSS observado permanece dentro do limite `max_rss_bytes`.
    pub fn check_rss(
        &self,
        observed_rss_bytes: u64,
        case_id: Option<&str>,
    ) -> Result<(), ResourceEnvelopeError> {
        if observed_rss_bytes > self.max_rss_bytes {
            return Err(ResourceEnvelopeError::RssExceeded {
                observed_rss_bytes,
                max_rss_bytes: self.max_rss_bytes,
                case_id: case_id.map(str::to_owned),
            });
        }
        Ok(())
    }

    /// Verifica se a duração de um caso permanece dentro do limite `max_case_duration_ms`.
    pub fn check_case_duration(
        &self,
        elapsed: Duration,
        case_id: &str,
    ) -> Result<(), ResourceEnvelopeError> {
        if elapsed > Duration::from_millis(self.max_case_duration_ms) {
            return Err(ResourceEnvelopeError::CaseDeadlineExceeded {
                case_id: case_id.to_owned(),
                elapsed_ms: duration_to_ceil_ms(elapsed),
                max_case_duration_ms: self.max_case_duration_ms,
            });
        }
        Ok(())
    }

    /// Verifica se a duração acumulada da suíte permanece dentro do limite `max_suite_duration_ms`.
    pub fn check_suite_duration(
        &self,
        elapsed: Duration,
        case_id: Option<&str>,
    ) -> Result<(), ResourceEnvelopeError> {
        if elapsed > Duration::from_millis(self.max_suite_duration_ms) {
            return Err(ResourceEnvelopeError::SuiteDeadlineExceeded {
                case_id: case_id.map(str::to_owned),
                elapsed_ms: duration_to_ceil_ms(elapsed),
                max_suite_duration_ms: self.max_suite_duration_ms,
            });
        }
        Ok(())
    }
}

/// Erro tipado de configuração, leitura ou violação do [`WorkerResourceEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ResourceEnvelopeError {
    /// Parâmetro de limite ausente, malformado ou igual a zero.
    InvalidLimit {
        /// Nome do campo ou flag CLI inválido.
        field: String,
        /// Motivo detalhado da rejeição.
        reason: String,
    },
    /// Falha ao obter a leitura de memória residente (RSS) do sistema operacional.
    RssReadFailed {
        /// Motivo da falha de leitura.
        reason: String,
    },
    /// Memória residente (RSS) excedeu `max_rss_bytes`.
    RssExceeded {
        /// RSS observado em bytes.
        observed_rss_bytes: u64,
        /// Limite configurado em bytes.
        max_rss_bytes: u64,
        /// Identificador do caso em execução, quando disponível.
        case_id: Option<String>,
    },
    /// Duração de um caso individual excedeu `max_case_duration_ms`.
    CaseDeadlineExceeded {
        /// Identificador do caso que excedeu o deadline.
        case_id: String,
        /// Tempo decorrido arredondado para cima em milissegundos.
        elapsed_ms: u64,
        /// Limite configurado em milissegundos.
        max_case_duration_ms: u64,
    },
    /// Duração acumulada da suíte excedeu `max_suite_duration_ms`.
    SuiteDeadlineExceeded {
        /// Identificador do caso em execução no momento do estouro, quando disponível.
        case_id: Option<String>,
        /// Tempo decorrido da suíte arredondado para cima em milissegundos.
        elapsed_ms: u64,
        /// Limite configurado em milissegundos.
        max_suite_duration_ms: u64,
    },
}

impl ResourceEnvelopeError {
    /// Retorna o código simbólico estável para consumidores automatizados e auditoria.
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidLimit { .. } => INVALID_RESOURCE_ENVELOPE_CODE,
            Self::RssReadFailed { .. } => RESOURCE_ENVELOPE_UNAVAILABLE_CODE,
            Self::RssExceeded { .. }
            | Self::CaseDeadlineExceeded { .. }
            | Self::SuiteDeadlineExceeded { .. } => RESOURCE_ENVELOPE_EXCEEDED_CODE,
        }
    }

    /// Serializa o erro em formato JSON estruturado para abortamento fail-closed.
    ///
    /// Nunca emite veredito `PASS`.
    pub fn to_structured_json(&self) -> Value {
        json!({
            "record_type": "error",
            "verdict": "ABORT_FAIL_CLOSED",
            "error_code": self.error_code(),
            "fail_closed": true,
            "detail": self,
            "message": self.to_string(),
        })
    }
}

impl fmt::Display for ResourceEnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimit { field, reason } => {
                write!(
                    f,
                    "{}: limite inválido para {field}: {reason}",
                    self.error_code()
                )
            }
            Self::RssReadFailed { reason } => {
                write!(
                    f,
                    "{}: falha ao ler RSS do processo: {reason}",
                    self.error_code()
                )
            }
            Self::RssExceeded {
                observed_rss_bytes,
                max_rss_bytes,
                case_id,
            } => match case_id {
                Some(cid) => write!(
                    f,
                    "{}: RSS observado ({observed_rss_bytes} bytes) excedeu max_rss_bytes ({max_rss_bytes} bytes) no caso {cid}",
                    self.error_code()
                ),
                None => write!(
                    f,
                    "{}: RSS observado ({observed_rss_bytes} bytes) excedeu max_rss_bytes ({max_rss_bytes} bytes)",
                    self.error_code()
                ),
            },
            Self::CaseDeadlineExceeded {
                case_id,
                elapsed_ms,
                max_case_duration_ms,
            } => write!(
                f,
                "{}: caso {case_id} excedeu max_case_duration_ms ({elapsed_ms} ms > {max_case_duration_ms} ms)",
                self.error_code()
            ),
            Self::SuiteDeadlineExceeded {
                case_id,
                elapsed_ms,
                max_suite_duration_ms,
            } => match case_id {
                Some(cid) => write!(
                    f,
                    "{}: suíte excedeu max_suite_duration_ms ({elapsed_ms} ms > {max_suite_duration_ms} ms) no caso {cid}",
                    self.error_code()
                ),
                None => write!(
                    f,
                    "{}: suíte excedeu max_suite_duration_ms ({elapsed_ms} ms > {max_suite_duration_ms} ms)",
                    self.error_code()
                ),
            },
        }
    }
}

impl std::error::Error for ResourceEnvelopeError {}

/// Interpreta um limite numérico inteiro positivo fornecido via CLI.
pub fn parse_cli_u64_limit(flag: &str, raw: &str) -> Result<u64, ResourceEnvelopeError> {
    let value = raw
        .parse::<u64>()
        .map_err(|e| ResourceEnvelopeError::InvalidLimit {
            field: flag.to_owned(),
            reason: format!("valor inteiro sem sinal inválido {raw:?}: {e}"),
        })?;
    if value == 0 {
        return Err(ResourceEnvelopeError::InvalidLimit {
            field: flag.to_owned(),
            reason: "valor deve ser maior que zero".into(),
        });
    }
    Ok(value)
}

fn duration_to_ceil_ms(elapsed: Duration) -> u64 {
    let ceil_ms = elapsed.as_micros().div_ceil(1_000);
    u64::try_from(ceil_ms).unwrap_or(u64::MAX)
}

//! {{description}}
//!
//! Substitua o contrato de exemplo abaixo pela lógica do domínio mantendo
//! validação *fail-closed* nas fronteiras públicas.

#![deny(missing_docs, missing_debug_implementations)]

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Nome canônico do crate gerado pelo template `cargo-generate` do Arkhe Chain.
pub const CRATE_NAME: &str = "{{project-name}}";

/// Verificação básica determinística do crate.
pub fn healthcheck() -> &'static str {
    CRATE_NAME
}

/// Erros determinísticos de validação do contrato do serviço.
#[non_exhaustive]
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ServiceError {
    /// O identificador de carga útil está vazio ou contém apenas espaços.
    #[error("identificador de requisição vazio")]
    EmptyRequestId,
}

/// Entrada mínima de contrato para o serviço.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ServiceRequest {
    /// Identificador único da requisição a ser validado em modo *fail-closed*.
    pub request_id: String,
}

impl ServiceRequest {
    /// Cria uma nova requisição de serviço com o identificador informado.
    pub fn new(request_id: impl Into<String>) -> Self {
        Self {
            request_id: request_id.into(),
        }
    }
}

/// Resposta determinística emitida pelo serviço após validação.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ServiceResponse {
    /// Identificador normalizado (sem espaços nas extremidades) da requisição aceita.
    pub request_id: String,
    /// Indica se a requisição foi aceita após passar pela validação *fail-closed*.
    pub accepted: bool,
}

/// Valida e processa uma requisição em modo *fail-closed*.
///
/// # Erros
///
/// Retorna [`ServiceError::EmptyRequestId`] quando `request.request_id` estiver vazio
/// ou contiver apenas espaços em branco.
pub fn process_request(request: &ServiceRequest) -> Result<ServiceResponse, ServiceError> {
    let trimmed = request.request_id.trim();
    if trimmed.is_empty() {
        return Err(ServiceError::EmptyRequestId);
    }

    Ok(ServiceResponse {
        request_id: trimmed.to_string(),
        accepted: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn healthcheck_retorna_nome_do_crate() {
        assert_eq!(healthcheck(), CRATE_NAME);
    }

    #[test]
    fn accepts_non_empty_request_id() {
        let req = ServiceRequest::new("req-001");
        let resp = process_request(&req).expect("requisição válida deve ser aceita");
        assert!(resp.accepted);
        assert_eq!(resp.request_id, "req-001");
    }

    #[test]
    fn rejects_empty_request_id_fail_closed() {
        let req = ServiceRequest::new("   ");
        assert_eq!(process_request(&req), Err(ServiceError::EmptyRequestId));
    }
}

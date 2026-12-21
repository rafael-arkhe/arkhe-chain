//! Esqueleto mínimo de serviço Rust do ecossistema Arkhe.
//!
//! Substitua o contrato de exemplo abaixo pela lógica do domínio mantendo
//! validação *fail-closed* nas fronteiras públicas.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Erros determinísticos de validação do contrato do serviço.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ServiceError {
    /// O identificador de carga útil está vazio ou contém apenas espaços.
    #[error("identificador de requisição vazio")]
    EmptyRequestId,
}

/// Entrada mínima de contrato para o serviço.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceRequest {
    pub request_id: String,
}

/// Resposta determinística emitida pelo serviço após validação.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceResponse {
    pub request_id: String,
    pub accepted: bool,
}

/// Valida e processa uma requisição em modo *fail-closed*.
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
    fn accepts_non_empty_request_id() {
        let req = ServiceRequest {
            request_id: "req-001".to_string(),
        };
        let resp = process_request(&req).expect("requisição válida deve ser aceita");
        assert!(resp.accepted);
        assert_eq!(resp.request_id, "req-001");
    }

    #[test]
    fn rejects_empty_request_id_fail_closed() {
        let req = ServiceRequest {
            request_id: "   ".to_string(),
        };
        assert_eq!(process_request(&req), Err(ServiceError::EmptyRequestId));
    }
}

//! Teste consumidor de contrato para o serviço instanciado a partir do template.
//!
//! Se a validação *fail-closed* em `process_request` for removida ou enfraquecida,
//! este teste falha imediatamente.

use {{crate_name}}::{process_request, ServiceError, ServiceRequest};

#[test]
fn contract_rejects_blank_request_and_roundtrips_json() {
    let rejected = process_request(&ServiceRequest::new(""));
    assert_eq!(rejected, Err(ServiceError::EmptyRequestId));

    let accepted = process_request(&ServiceRequest::new("contract-check-1"))
        .expect("requisição válida deve satisfazer o contrato");

    let serialized = serde_json::to_string(&accepted).expect("resposta deve serializar em JSON");
    assert!(serialized.contains("contract-check-1"));
}

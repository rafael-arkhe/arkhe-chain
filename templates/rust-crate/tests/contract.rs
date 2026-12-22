//! Teste consumidor de contrato para o serviço instanciado a partir do template.
//!
//! Se a validação *fail-closed* em `process_request` for removida ou enfraquecida,
//! este teste falha imediatamente.

use {{crate_name}}::{process_request, ServiceError, ServiceRequest, ServiceResponse};
use proptest::prelude::*;

#[test]
fn contract_rejects_blank_request_and_roundtrips_json() {
    let rejected = process_request(&ServiceRequest {
        request_id: String::new(),
    });
    assert_eq!(rejected, Err(ServiceError::EmptyRequestId));

    let accepted = process_request(&ServiceRequest {
        request_id: "contract-check-1".to_string(),
    })
    .expect("requisição válida deve satisfazer o contrato");

    let serialized = serde_json::to_string(&accepted).expect("resposta deve serializar em JSON");
    assert!(serialized.contains("contract-check-1"));
}

proptest! {
    #[test]
    fn prop_whitespace_only_request_id_fails_closed(raw in "\\s*") {
        let result = process_request(&ServiceRequest { request_id: raw });
        prop_assert_eq!(result, Err(ServiceError::EmptyRequestId));
    }

    #[test]
    fn prop_non_empty_trimmed_request_id_roundtrips_deterministically(raw in ".*\\S.*") {
        let expected_id = raw.trim().to_string();
        let response = process_request(&ServiceRequest { request_id: raw })
            .expect("identificador não-vazio após trim() deve ser aceito");

        prop_assert!(response.accepted);
        prop_assert_eq!(&response.request_id, &expected_id);

        let encoded = serde_json::to_string(&response)
            .expect("resposta aceita deve serializar em JSON");
        let decoded: ServiceResponse = serde_json::from_str(&encoded)
            .expect("JSON serializado deve desserializar em ServiceResponse");
        prop_assert_eq!(decoded, response);
    }
}

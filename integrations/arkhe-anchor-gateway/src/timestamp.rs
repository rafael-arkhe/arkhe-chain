//! Provedores de prova de carimbo de tempo (RFC 3161 CMS TSA).

use crate::witness::{
    build_hardened_http_client, is_loopback_endpoint, read_http_body_bounded,
    validate_egress_endpoint, MAX_WITNESS_RESPONSE_BYTES,
};
use crate::GatewayError;
use arkhe_verify_core::anchor_attestation::AnchorTimestampProof;
use arkhe_verify_core::rfc3161::{
    build_p256_tsa_chain_from_seeds, build_rfc3161_cms_token_from_seed, build_timestamp_req_der,
    parse_timestamp_resp_der, verify_rfc3161_cms_token,
};
use async_trait::async_trait;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Interface de provedor externo de carimbo de tempo.
#[async_trait]
pub trait TimestampProvider: Send + Sync {
    async fn timestamp(
        &self,
        message_imprint: &[u8; 32],
    ) -> Result<AnchorTimestampProof, GatewayError>;

    /// Verificação leve de alcançabilidade para sondas `/readyz`.
    async fn health_check(&self) -> bool {
        true
    }
}

/// Cliente HTTP RFC 3161 TSA que envia `TimeStampReq` DER e valida o `TimeStampToken` CMS
/// contra certificados raiz X.509 fixados antes de retornar.
#[derive(Debug, Clone)]
pub struct HttpRfc3161TsaProvider {
    pub tsa_id: String,
    pub endpoint: String,
    pub pinned_root_certs_der: Vec<Vec<u8>>,
    pub timeout_ms: u64,
}

#[async_trait]
impl TimestampProvider for HttpRfc3161TsaProvider {
    async fn timestamp(
        &self,
        message_imprint: &[u8; 32],
    ) -> Result<AnchorTimestampProof, GatewayError> {
        if self.pinned_root_certs_der.is_empty() {
            return Err(GatewayError::TimestampProof(
                "certificados raiz X.509 da TSA não fixados".into(),
            ));
        }
        let endpoint = validate_egress_endpoint(&self.endpoint, "endpoint TSA")
            .map_err(GatewayError::TimestampProof)?;
        let req_der =
            build_timestamp_req_der(message_imprint, None).map_err(GatewayError::TimestampProof)?;
        let client = build_hardened_http_client(
            Duration::from_millis(self.timeout_ms.max(500)),
            is_loopback_endpoint(&endpoint),
        )
        .map_err(GatewayError::TimestampProof)?;
        let req = client
            .post(&endpoint)
            .header("content-type", "application/timestamp-query")
            .body(req_der);
        let resp = arkhe_telemetry::apply_w3c_trace_headers(
            req,
            |_, _| false,
            |req, name, value| req.header(name, value),
        )
        .send()
        .await
        .map_err(|e| GatewayError::TimestampProof(format!("falha TSA {endpoint}: {e}")))?;
        if !resp.status().is_success() {
            return Err(GatewayError::TimestampProof(format!(
                "TSA retornou HTTP {}",
                resp.status()
            )));
        }
        let resp_der = read_http_body_bounded(resp, MAX_WITNESS_RESPONSE_BYTES, "resposta TSA")
            .await
            .map_err(GatewayError::TimestampProof)?;
        let token_der =
            parse_timestamp_resp_der(&resp_der).map_err(GatewayError::TimestampProof)?;
        let verified =
            verify_rfc3161_cms_token(&token_der, message_imprint, &self.pinned_root_certs_der)
                .map_err(GatewayError::TimestampProof)?;
        Ok(AnchorTimestampProof::Rfc3161Cms {
            tsa_id: self.tsa_id.clone(),
            token_der_hex: hex::encode(&token_der),
            gen_time: verified.gen_time,
            message_imprint_hex: hex::encode(message_imprint),
        })
    }

    async fn health_check(&self) -> bool {
        if self.pinned_root_certs_der.is_empty() {
            return false;
        }
        let Ok(endpoint) = validate_egress_endpoint(&self.endpoint, "endpoint TSA") else {
            return false;
        };
        let Ok(client) = build_hardened_http_client(
            Duration::from_millis(self.timeout_ms.clamp(250, 1500)),
            is_loopback_endpoint(&endpoint),
        ) else {
            return false;
        };
        match client.head(&endpoint).send().await {
            Ok(resp) => !resp.status().is_server_error() && !resp.status().is_redirection(),
            Err(_) => false,
        }
    }
}

/// Provedor RFC 3161 CMS determinístico em memória (para testes de integração offline).
pub struct LocalRfc3161TsaProvider {
    tsa_id: String,
    leaf_seed: [u8; 32],
    root_der: Vec<u8>,
    leaf_der: Vec<u8>,
    fixed_time: Option<u64>,
    serial: AtomicU64,
}

impl LocalRfc3161TsaProvider {
    pub fn new(
        tsa_id: impl Into<String>,
        root_seed: [u8; 32],
        leaf_seed: [u8; 32],
        not_before: u64,
        not_after: u64,
        fixed_time: Option<u64>,
    ) -> Result<Self, GatewayError> {
        let (root_der, leaf_der) =
            build_p256_tsa_chain_from_seeds(&root_seed, &leaf_seed, not_before, not_after)
                .map_err(GatewayError::TimestampProof)?;
        Ok(Self {
            tsa_id: tsa_id.into(),
            leaf_seed,
            root_der,
            leaf_der,
            fixed_time,
            serial: AtomicU64::new(1),
        })
    }

    pub fn root_cert_der_hex(&self) -> String {
        hex::encode(&self.root_der)
    }
}

#[async_trait]
impl TimestampProvider for LocalRfc3161TsaProvider {
    async fn timestamp(
        &self,
        message_imprint: &[u8; 32],
    ) -> Result<AnchorTimestampProof, GatewayError> {
        let gen_time = self.fixed_time.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
        });
        let serial = self.serial.fetch_add(1, Ordering::Relaxed);
        let token_der = build_rfc3161_cms_token_from_seed(
            message_imprint,
            serial,
            gen_time,
            &self.leaf_seed,
            &[self.leaf_der.clone(), self.root_der.clone()],
        )
        .map_err(GatewayError::TimestampProof)?;
        Ok(AnchorTimestampProof::Rfc3161Cms {
            tsa_id: self.tsa_id.clone(),
            token_der_hex: hex::encode(&token_der),
            gen_time,
            message_imprint_hex: hex::encode(message_imprint),
        })
    }
}

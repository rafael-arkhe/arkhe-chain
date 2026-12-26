//! Contrato e cliente HTTP autenticado do `arkhe-anchor-gateway` para carimbo de tempo
//! RFC 3161 CMS e coassinaturas Ed25519 de testemunhas.

use crate::{require, Error, Result};
use arkhe_verify_core::anchor_attestation::{
    AnchorTimestampProof, AnchorWitnessSignature as AttestationWitness,
};
use arkhe_wormgraph::anchor::{TimestampProof, WitnessCosignature};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Timeout padrão de conexão TCP/TLS ao `arkhe-anchor-gateway`.
pub const DEFAULT_GATEWAY_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Timeout padrão total de requisição ao `arkhe-anchor-gateway`.
pub const DEFAULT_GATEWAY_TIMEOUT: Duration = Duration::from_secs(15);
/// Tamanho máximo aceito para o corpo JSON retornado pelo `arkhe-anchor-gateway` (1 MiB).
pub const MAX_GATEWAY_RESPONSE_BYTES: usize = 1024 * 1024;

/// Resultado autenticado do `arkhe-anchor-gateway` contendo prova RFC 3161 CMS e
/// coassinaturas Ed25519 de testemunhas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayCosignOutcome {
    pub timestamp_proof: TimestampProof,
    pub gen_time: u64,
    pub witness_signatures: Vec<WitnessCosignature>,
}

/// Cliente abstrato para solicitar carimbo de tempo RFC 3161 CMS e coassinaturas de
/// testemunhas ao `arkhe-anchor-gateway`.
#[async_trait]
pub trait RitualAnchorGateway: Send + Sync {
    async fn timestamp_and_cosign(
        &self,
        checkpoint_digest: [u8; 32],
        timestamp_imprint: [u8; 32],
        witness_domain: &[u8],
    ) -> Result<GatewayCosignOutcome>;
}

#[derive(Debug, Serialize)]
struct GatewayCosignRequestPayload {
    checkpoint_digest_hex: String,
    timestamp_imprint_hex: String,
    witness_domain_hex: String,
}

#[derive(Debug, Deserialize)]
struct GatewayCosignResponsePayload {
    timestamp_proof: AnchorTimestampProof,
    witness_signatures: Vec<AttestationWitness>,
}

/// Cliente HTTP autenticado (Bearer) para o endpoint `/v1/timestamp-and-cosign` do
/// `arkhe-anchor-gateway`.
#[derive(Debug, Clone)]
pub struct HttpRitualAnchorGateway {
    base_url: String,
    bearer_token: String,
    client: reqwest::Client,
}

fn is_forbidden_link_local_or_metadata_ip(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let lower = bare.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() || arkhe_core::egress::is_metadata_hostname(&lower) {
        return true;
    }
    match bare.parse::<std::net::IpAddr>() {
        Ok(ip) => {
            if arkhe_core::egress::validate_outbound_ip(ip, true).is_err() {
                return true;
            }
            if let std::net::IpAddr::V6(v6) = ip {
                let segs = v6.segments();
                let is_v4_embedded = segs[0] == 0
                    && segs[1] == 0
                    && segs[2] == 0
                    && segs[3] == 0
                    && segs[4] == 0
                    && (segs[5] == 0xffff || segs[5] == 0);
                if is_v4_embedded && (segs[6] >> 8) == 169 && (segs[6] & 0xff) == 254 {
                    return true;
                }
            }
            false
        }
        Err(_) => false,
    }
}

fn is_loopback_host(host: &str) -> bool {
    let bare = host
        .trim_end_matches('.')
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim_end_matches('.'));
    if bare.eq_ignore_ascii_case("localhost") || bare.to_ascii_lowercase().ends_with(".localhost") {
        return true;
    }
    bare.parse::<std::net::IpAddr>()
        .is_ok_and(arkhe_core::egress::is_loopback_ip)
}

fn validate_gateway_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidEndpointUrl("gateway url empty".into()));
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|e| Error::InvalidEndpointUrl(format!("invalid gateway url: {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(Error::InvalidEndpointUrl(
            "gateway url must not contain userinfo".into(),
        ));
    }
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(Error::InvalidEndpointUrl(
            "gateway url must use https or loopback http".into(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| Error::InvalidEndpointUrl("gateway url missing host".into()))?;
    if is_forbidden_link_local_or_metadata_ip(host) {
        return Err(Error::InvalidEndpointUrl(
            "gateway url targets forbidden link-local or metadata address".into(),
        ));
    }
    if scheme == "http" && !is_loopback_host(host) {
        return Err(Error::InvalidEndpointUrl(
            "gateway url must use https or loopback".into(),
        ));
    }
    Ok(trimmed.trim_end_matches('/').to_string())
}

async fn read_gateway_body_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(Error::ResponseTooLarge { max_bytes });
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| Error::Rejected("invalid anchor gateway response"))?
    {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(Error::ResponseTooLarge { max_bytes });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

impl HttpRitualAnchorGateway {
    pub fn new(base_url: impl Into<String>, bearer_token: impl Into<String>) -> Result<Self> {
        let base_url = validate_gateway_url(&base_url.into())?;
        let bearer_token = bearer_token.into();
        require(
            !bearer_token.trim().is_empty(),
            "gateway bearer token empty",
        )?;
        let allow_loopback = reqwest::Url::parse(&base_url)
            .ok()
            .and_then(|u| u.host_str().map(is_loopback_host))
            .unwrap_or(false);
        let client = arkhe_core::egress::build_hardened_http_client(
            DEFAULT_GATEWAY_TIMEOUT,
            DEFAULT_GATEWAY_CONNECT_TIMEOUT,
            allow_loopback,
        )
        .map_err(|_| Error::Rejected("failed to build anchor gateway http client"))?;
        Ok(Self {
            base_url,
            bearer_token,
            client,
        })
    }
}

#[async_trait]
impl RitualAnchorGateway for HttpRitualAnchorGateway {
    async fn timestamp_and_cosign(
        &self,
        checkpoint_digest: [u8; 32],
        timestamp_imprint: [u8; 32],
        witness_domain: &[u8],
    ) -> Result<GatewayCosignOutcome> {
        let endpoint = format!("{}/v1/timestamp-and-cosign", self.base_url);
        let payload = GatewayCosignRequestPayload {
            checkpoint_digest_hex: hex::encode(checkpoint_digest),
            timestamp_imprint_hex: hex::encode(timestamp_imprint),
            witness_domain_hex: hex::encode(witness_domain),
        };
        let req = arkhe_telemetry::apply_w3c_trace_headers(
            self.client
                .post(&endpoint)
                .bearer_auth(&self.bearer_token)
                .json(&payload),
            |builder, name| {
                builder
                    .try_clone()
                    .and_then(|cloned| cloned.build().ok())
                    .is_some_and(|built| built.headers().contains_key(name))
            },
            |builder, name, value| builder.header(name, value),
        );
        let resp = req
            .send()
            .await
            .map_err(|_| Error::Rejected("anchor gateway request failed"))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(Error::RedirectRejected(status.as_u16()));
        }
        if !status.is_success() {
            return Err(Error::Rejected("anchor gateway rejected request"));
        }
        let body_bytes = read_gateway_body_bounded(resp, MAX_GATEWAY_RESPONSE_BYTES).await?;
        let body: GatewayCosignResponsePayload = serde_json::from_slice(&body_bytes)
            .map_err(|_| Error::Rejected("invalid anchor gateway response"))?;
        let (timestamp_proof, gen_time) = match body.timestamp_proof {
            AnchorTimestampProof::Rfc3161Cms {
                tsa_id,
                token_der_hex,
                gen_time,
                message_imprint_hex,
            } => (
                TimestampProof::Rfc3161CmsToken {
                    tsa_id,
                    token_der_hex,
                    gen_time,
                    message_imprint_hex,
                },
                gen_time,
            ),
            AnchorTimestampProof::Rekor { .. } => {
                return Err(Error::Rejected(
                    "anchor gateway must return RFC 3161 CMS token",
                ));
            }
        };
        require(
            !body.witness_signatures.is_empty(),
            "empty witness signatures from gateway",
        )?;
        let mut witness_signatures = Vec::with_capacity(body.witness_signatures.len());
        for w in body.witness_signatures {
            let pk_bytes = hex::decode(&w.public_key_hex)
                .map_err(|_| Error::Rejected("invalid witness public_key_hex"))?;
            let public_key: [u8; 32] = pk_bytes
                .try_into()
                .map_err(|_| Error::Rejected("invalid witness public key length"))?;
            witness_signatures.push(WitnessCosignature {
                public_key,
                signature_hex: w.signature_hex,
            });
        }
        Ok(GatewayCosignOutcome {
            timestamp_proof,
            gen_time,
            witness_signatures,
        })
    }
}

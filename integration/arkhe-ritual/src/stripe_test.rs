//! Stripe test-mode PaymentIntent adapter. Stripe JSON is authenticated through TLS;
//! our bridge signs the normalized observation. It is NOT a Stripe/TEE signature.
use crate::{
    crypto::{digest, Envelope, Hash},
    destination::EVIDENCE,
    protocol::DestinationEvidence,
    require,
    store::Acquired,
    Error,
};
use async_trait::async_trait;
use ed25519_dalek::{SigningKey, VerifyingKey};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgPool, Row};
use std::time::Duration;

pub const DESTINATION: &str = "stripe-test:v1";
const POST_WINDOW: i64 = 23 * 60 * 60;
const STRIPE_API_BASE_URL: &str = "https://api.stripe.com";
/// Tamanho máximo aceito para o corpo JSON retornado pela API Stripe (1 MiB).
pub const MAX_STRIPE_RESPONSE_BYTES: usize = 1_048_576;
#[derive(Debug, thiserror::Error)]
pub enum StripeError {
    #[error("Stripe test key missing or not sk_test_")]
    TestKeyRequired,
    #[error("Stripe transport failed; result may be unknown")]
    Transport,
    #[error("Stripe HTTP status {0}; no automatic retry")]
    Http(u16),
    #[error("Stripe result not succeeded; retrieve/reconcile the existing resource")]
    NotSucceeded,
    #[error("idempotency replay window expired; manual reconciliation required")]
    WindowExpired,
    #[error("Stripe protocol: {0}")]
    Protocol(&'static str),
    #[error(transparent)]
    Core(#[from] Error),
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    #[error(transparent)]
    Encoding(#[from] serde_json::Error),
}
pub type StripeResult<T> = std::result::Result<T, StripeError>;
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestPayment {
    pub version: u8,
    pub amount_minor: u32,
    pub currency: String,
}
impl TestPayment {
    pub fn validate(&self) -> StripeResult<()> {
        if self.version != 1 || self.currency != "usd" || !(50..=100).contains(&self.amount_minor) {
            return Err(StripeError::Protocol(
                "test payload permits only 50..100 USD cents, version 1",
            ));
        }
        Ok(())
    }
}
#[derive(Debug, Clone)]
pub enum StripeCall {
    Create {
        key: String,
        amount: u32,
        currency: String,
        effect: String,
        payload: String,
    },
    Retrieve {
        id: String,
    },
}
/// Metadados Arkhe observados em um `PaymentIntent` da API Stripe.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StripePaymentIntentMetadata {
    #[serde(default)]
    pub arkhe_effect_id: Option<String>,
    #[serde(default)]
    pub arkhe_payload_digest: Option<String>,
}

/// Subconjunto mínimo observado de um `PaymentIntent` da API Stripe.
///
/// Campos sensíveis ou não observados (como `client_secret`) são descartados
/// durante a desserialização e nunca retidos em memória em [`StripeResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StripePaymentIntentSubset {
    pub id: String,
    pub object: String,
    #[serde(default)]
    pub livemode: Option<bool>,
    #[serde(default)]
    pub amount: Option<u64>,
    #[serde(default)]
    pub amount_received: Option<u64>,
    #[serde(default)]
    pub currency: Option<String>,
    pub status: String,
    #[serde(default)]
    pub metadata: StripePaymentIntentMetadata,
}

#[derive(Debug, Clone)]
pub struct StripeResponse {
    pub status: u16,
    pub request_id: Option<String>,
    pub body: StripePaymentIntentSubset,
}
#[async_trait]
pub trait StripeTransport: Send + Sync {
    async fn call(&self, call: StripeCall) -> StripeResult<StripeResponse>;
}
/// Fixed HTTPS origin, no redirects, no live keys. Not Debug to prevent key logging.
pub struct StripeHttps {
    client: reqwest::Client,
    base_url: String,
}
impl StripeHttps {
    fn build_client(
        test_key: &str,
        https_only: bool,
        allow_loopback: bool,
    ) -> StripeResult<reqwest::Client> {
        if !test_key.starts_with("sk_test_") || test_key.len() < 16 {
            return Err(StripeError::TestKeyRequired);
        }
        let mut header = HeaderValue::from_str(&format!("Bearer {test_key}"))
            .map_err(|_| StripeError::TestKeyRequired)?;
        header.set_sensitive(true);
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, header);
        arkhe_core::egress::hardened_http_client_builder(
            Duration::from_secs(15),
            Duration::from_secs(5),
            allow_loopback,
        )
        .default_headers(headers)
        .https_only(https_only)
        .user_agent("arkhe-ritual-stripe-test/0.1")
        .build()
        .map_err(|_| StripeError::Transport)
    }

    pub fn new(test_key: &str) -> StripeResult<Self> {
        let client = Self::build_client(test_key, true, false)?;
        Ok(Self {
            client,
            base_url: STRIPE_API_BASE_URL.to_owned(),
        })
    }

    /// Constrói `StripeHttps` apontando exclusivamente para um endpoint de loopback
    /// local (uso em testes de integração), preservando `.no_proxy()` e `SafeEgressResolver`.
    pub fn with_base_url(test_key: &str, base_url: impl Into<String>) -> StripeResult<Self> {
        let raw = base_url.into();
        let parsed = arkhe_core::egress::validate_rpc_or_http_endpoint(&raw, true)
            .map_err(|_| StripeError::Protocol("test base_url must target loopback"))?;
        let host = parsed
            .host_str()
            .ok_or(StripeError::Protocol("test base_url must target loopback"))?;
        let bare = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        let lower = bare.trim_end_matches('.').to_ascii_lowercase();
        let is_loopback = lower == "localhost"
            || lower.ends_with(".localhost")
            || bare
                .parse::<std::net::IpAddr>()
                .is_ok_and(arkhe_core::egress::is_loopback_ip);
        if !is_loopback {
            return Err(StripeError::Protocol("test base_url must target loopback"));
        }
        let client = Self::build_client(test_key, false, true)?;
        Ok(Self {
            client,
            base_url: raw.trim().trim_end_matches('/').to_owned(),
        })
    }
}

/// Lê o corpo HTTP da resposta Stripe de forma incremental até `max_bytes`.
async fn read_stripe_body_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> StripeResult<Vec<u8>> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(StripeError::Protocol("oversized provider response"));
        }
    }
    let initial_capacity = resp
        .content_length()
        .and_then(|len| usize::try_from(len).ok())
        .map_or(0, |len| len.min(max_bytes));
    let mut body = Vec::with_capacity(initial_capacity);
    while let Some(chunk) = resp.chunk().await.map_err(|_| StripeError::Transport)? {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(StripeError::Protocol("oversized provider response"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[async_trait]
impl StripeTransport for StripeHttps {
    async fn call(&self, call: StripeCall) -> StripeResult<StripeResponse> {
        let req = match call {
            StripeCall::Create {
                key,
                amount,
                currency,
                effect,
                payload,
            } => self
                .client
                .post(format!("{}/v1/payment_intents", self.base_url))
                .header("Idempotency-Key", key)
                .form(&[
                    ("amount", amount.to_string()),
                    ("currency", currency),
                    ("payment_method", "pm_card_visa".into()),
                    ("payment_method_types[]", "card".into()),
                    ("confirm", "true".into()),
                    ("metadata[arkhe_effect_id]", effect),
                    ("metadata[arkhe_payload_digest]", payload),
                ]),
            StripeCall::Retrieve { id } => {
                if !valid_id(&id) {
                    return Err(StripeError::Protocol("invalid PaymentIntent ID"));
                }
                self.client
                    .get(format!("{}/v1/payment_intents/{id}", self.base_url))
            }
        };
        let req = arkhe_telemetry::apply_w3c_trace_headers(
            req,
            |builder, name| {
                builder
                    .try_clone()
                    .and_then(|cloned| cloned.build().ok())
                    .is_some_and(|built| built.headers().contains_key(name))
            },
            |builder, name, value| builder.header(name, value),
        );
        let response = req.send().await.map_err(|_| StripeError::Transport)?;
        let status = response.status().as_u16();
        let request_id = response
            .headers()
            .get("request-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        if !(200..300).contains(&status) {
            return Err(StripeError::Http(status));
        }
        // Raw body may contain client_secret: never log or persist it.
        let bytes = read_stripe_body_bounded(response, MAX_STRIPE_RESPONSE_BYTES).await?;
        let value = arkhe_verify_core::parse_json_value_no_duplicate_keys(&bytes)
            .map_err(|_| StripeError::Protocol("invalid or duplicate-key JSON response"))?;
        let body: StripePaymentIntentSubset = serde_json::from_value(value)?;
        Ok(StripeResponse {
            status,
            request_id,
            body,
        })
    }
}
fn valid_id(id: &str) -> bool {
    id.starts_with("pi_")
        && id.len() <= 128
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}
#[derive(Debug, Clone, Serialize)]
pub struct Observation {
    pub payment_intent: String,
    pub stripe_request_id: Option<String>,
    pub status: String,
    pub livemode: bool,
    pub amount_minor: u32,
    pub currency: String,
    pub effect: Hash,
    pub evidence: Option<Envelope>,
}
pub struct StripeTestDestination<T: StripeTransport> {
    pool: PgPool,
    transport: T,
    key: SigningKey,
}
impl<T: StripeTransport> StripeTestDestination<T> {
    pub fn new(pool: PgPool, transport: T, bridge_key: SigningKey) -> Self {
        Self {
            pool,
            transport,
            key: bridge_key,
        }
    }
    pub fn public_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }
    /// A new external POST requires the exact acquired effect/epoch. The journal is
    /// committed BEFORE networking, bounding ambiguous replay to 23 hours.
    pub async fn deliver(&self, acquired: &Acquired) -> StripeResult<Observation> {
        require(
            acquired.request.destination == DESTINATION,
            "Stripe destination mismatch",
        )?;
        acquired.request.check_payload(&acquired.payload)?;
        let payment: TestPayment = serde_json::from_slice(&acquired.payload)?;
        payment.validate()?;
        let mut tx = crate::store::begin_worker_tx(&self.pool).await?;
        let row=sqlx::query("SELECT e.state,e.epoch,e.request_json,e.payload,a.id,a.epoch AS attempt_epoch,a.state AS attempt_state FROM ritual_effects e JOIN ritual_attempts a ON a.effect=e.id WHERE e.id=$1 AND a.id=$2 FOR UPDATE OF e,a")
            .bind(acquired.effect.as_slice()).bind(acquired.attempt).fetch_one(&mut *tx).await?;
        require(
            row.get::<String, _>("state") == "dispatched"
                && row.get::<i64, _>("epoch") == acquired.epoch
                && row.get::<i64, _>("attempt_epoch") == acquired.epoch
                && row.get::<String, _>("attempt_state") == "in_flight"
                && row.get::<Value, _>("request_json") == serde_json::to_value(&acquired.request)?
                && row.get::<Vec<u8>, _>("payload") == acquired.payload,
            "Stripe stale or changed dispatch",
        )?;
        let now: i64 =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                .fetch_one(&mut *tx)
                .await?;
        let key = format!("arkhe-effect-v1-{}", hex::encode(acquired.effect));
        sqlx::query("INSERT INTO ritual_stripe_requests(effect,payload_digest,idempotency_key,first_post,post_until) VALUES($1,$2,$3,$4,$5) ON CONFLICT(effect) DO NOTHING")
            .bind(acquired.effect.as_slice()).bind(acquired.request.payload_digest.as_slice()).bind(&key).bind(now).bind(now+POST_WINDOW).execute(&mut *tx).await?;
        let journal=sqlx::query("SELECT payload_digest,idempotency_key,post_until,remote_id FROM ritual_stripe_requests WHERE effect=$1 FOR UPDATE")
            .bind(acquired.effect.as_slice()).fetch_one(&mut *tx).await?;
        require(
            journal.get::<Vec<u8>, _>("payload_digest") == acquired.request.payload_digest
                && journal.get::<String, _>("idempotency_key") == key,
            "Stripe journal content mismatch",
        )?;
        let id: Option<String> = journal.get("remote_id");
        let within_window = now < journal.get::<i64, _>("post_until");
        if id.is_none() && !within_window {
            return Err(StripeError::WindowExpired);
        }
        tx.commit().await?;
        let call = if within_window {
            StripeCall::Create {
                key,
                amount: payment.amount_minor,
                currency: payment.currency.clone(),
                effect: hex::encode(acquired.effect),
                payload: hex::encode(acquired.request.payload_digest),
            }
        } else {
            StripeCall::Retrieve {
                id: id.ok_or(StripeError::WindowExpired)?,
            }
        };
        let response = self.transport.call(call).await?;
        self.observe(
            acquired.effect,
            acquired.request.payload_digest,
            &payment,
            response,
        )
        .await
    }
    /// Retrieve only an already persisted provider ID. No search-by-metadata or
    /// "not found" inference, and no POST, including after the replay window.
    pub async fn lookup(&self, acquired: &Acquired) -> StripeResult<Option<Observation>> {
        acquired.request.check_payload(&acquired.payload)?;
        let payment: TestPayment = serde_json::from_slice(&acquired.payload)?;
        payment.validate()?;
        let mut tx = crate::store::begin_worker_tx(&self.pool).await?;
        let id: Option<Option<String>> =
            sqlx::query_scalar("SELECT remote_id FROM ritual_stripe_requests WHERE effect=$1")
                .bind(acquired.effect.as_slice())
                .fetch_optional(&mut *tx)
                .await?;
        tx.commit().await?;
        let Some(Some(id)) = id else {
            return Ok(None);
        };
        let response = self.transport.call(StripeCall::Retrieve { id }).await?;
        self.observe(
            acquired.effect,
            acquired.request.payload_digest,
            &payment,
            response,
        )
        .await
        .map(Some)
    }
    pub async fn lookup_effect(&self, effect: Hash) -> StripeResult<Option<Observation>> {
        let mut tx = crate::store::begin_worker_tx(&self.pool).await?;
        let row=sqlx::query("SELECT e.request_json,e.payload,a.id,a.epoch FROM ritual_effects e JOIN ritual_attempts a ON a.effect=e.id WHERE e.id=$1 ORDER BY a.epoch DESC LIMIT 1")
            .bind(effect.as_slice()).fetch_optional(&mut *tx).await?;
        tx.commit().await?;
        let Some(row) = row else {
            return Ok(None);
        };
        self.lookup(&Acquired {
            effect,
            attempt: row.get("id"),
            epoch: row.get("epoch"),
            request: serde_json::from_value(row.get("request_json"))?,
            payload: row.get("payload"),
        })
        .await
    }
    async fn observe(
        &self,
        effect: Hash,
        payload: Hash,
        payment: &TestPayment,
        response: StripeResponse,
    ) -> StripeResult<Observation> {
        if !(200..300).contains(&response.status) {
            return Err(StripeError::Http(response.status));
        }
        let b = &response.body;
        let id = b.id.as_str();
        if id.is_empty() {
            return Err(StripeError::Protocol("missing PaymentIntent ID"));
        }
        let expected_effect = hex::encode(effect);
        let expected_payload = hex::encode(payload);
        if !valid_id(id)
            || b.object != "payment_intent"
            || b.livemode != Some(false)
            || b.amount != Some(u64::from(payment.amount_minor))
            || b.currency.as_deref() != Some(payment.currency.as_str())
            || b.metadata.arkhe_effect_id.as_deref() != Some(expected_effect.as_str())
            || b.metadata.arkhe_payload_digest.as_deref() != Some(expected_payload.as_str())
        {
            return Err(StripeError::Protocol(
                "provider identity, mode or payload mismatch",
            ));
        }
        if b.status.is_empty() {
            return Err(StripeError::Protocol("missing status"));
        }
        let status = b.status.clone();
        let success =
            status == "succeeded" && b.amount_received == Some(u64::from(payment.amount_minor));
        let evidence = if success {
            let result = digest(
                b"AKG:RITUAL:STRIPE-TEST-RESULT:v1\0",
                &(id, payment.amount_minor, &payment.currency, &status),
            )?;
            Some(Envelope::sign(
                &DestinationEvidence {
                    effect,
                    payload,
                    destination: DESTINATION.into(),
                    result,
                    succeeded: true,
                },
                EVIDENCE,
                &self.key,
            )?)
        } else {
            None
        };
        let observation = Observation {
            payment_intent: id.into(),
            stripe_request_id: response.request_id.clone(),
            status: status.clone(),
            livemode: false,
            amount_minor: payment.amount_minor,
            currency: payment.currency.clone(),
            effect,
            evidence: evidence.clone(),
        };
        // Never replace an earlier ID or regress a confirmed success.
        let mut tx = crate::store::begin_worker_tx(&self.pool).await?;
        let n=sqlx::query("UPDATE ritual_stripe_requests SET remote_id=$2,remote_request_id=$3,provider_status=$4,evidence=$5 WHERE effect=$1 AND (remote_id IS NULL OR remote_id=$2) AND (provider_status IS DISTINCT FROM 'succeeded' OR $4='succeeded')")
            .bind(effect.as_slice()).bind(id).bind(response.request_id).bind(status).bind(evidence.map(serde_json::to_value).transpose()?).execute(&mut *tx).await?.rows_affected();
        if n != 1 {
            return Err(StripeError::Protocol(
                "provider ID changed or success regressed",
            ));
        }
        tx.commit().await?;
        Ok(observation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tracing::Instrument;

    async fn read_http_request(
        stream: &mut tokio::net::TcpStream,
    ) -> (String, HashMap<String, String>) {
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        let header_end = loop {
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if raw.len() >= 16 * 1024 {
                break raw.len();
            }
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => break raw.len(),
                Ok(n) => raw.extend_from_slice(&buf[..n]),
            }
        };
        let head = String::from_utf8_lossy(&raw[..header_end]);
        let mut lines = head.lines();
        let request_line = lines.next().unwrap_or_default().to_string();
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        if let Some(content_len) = headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok())
        {
            let target_len = header_end.saturating_add(content_len);
            while raw.len() < target_len {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => raw.extend_from_slice(&buf[..n]),
                }
            }
        }
        (request_line, headers)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stripe_https_rejects_oversized_response_stream_before_buffering_and_propagates_traceparent(
    ) {
        static TELEMETRY_INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
        TELEMETRY_INIT
            .get_or_init(|| async {
                let _ = arkhe_telemetry::init("arkhe-ritual-stripe-test", "info").await;
            })
            .await;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock Stripe HTTP server");
        let addr = listener.local_addr().unwrap();
        type CapturedRequest = (String, HashMap<String, String>);
        let captured: Arc<Mutex<Vec<CapturedRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured);

        let server = tokio::spawn(async move {
            // 1. Resposta com Content-Length > 1 MiB fechada antes de enviar o corpo completo:
            //    deve ser rejeitada imediatamente pelo corte antecipado de content_length().
            {
                let (mut stream, _) = listener.accept().await.unwrap();
                let _ = read_http_request(&mut stream).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    MAX_STRIPE_RESPONSE_BYTES + 1
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }

            // 2. Resposta Transfer-Encoding: chunked excedendo 1 MiB sem chunk terminador:
            //    deve falhar de forma fail-closed durante a leitura incremental por chunks.
            {
                let (mut stream, _) = listener.accept().await.unwrap();
                let _ = read_http_request(&mut stream).await;
                let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                if stream.write_all(head.as_bytes()).await.is_ok() {
                    let chunk_payload = vec![b'a'; 64 * 1024];
                    let chunk_header = format!("{:x}\r\n", chunk_payload.len());
                    for _ in 0..17 {
                        if stream.write_all(chunk_header.as_bytes()).await.is_err()
                            || stream.write_all(&chunk_payload).await.is_err()
                            || stream.write_all(b"\r\n").await.is_err()
                        {
                            break;
                        }
                    }
                }
                let _ = stream.shutdown().await;
            }

            // 3 e 4. Chamadas válidas Create e Retrieve verificando propagação W3C traceparent/tracestate.
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (req_line, headers) = read_http_request(&mut stream).await;
                captured_clone.lock().unwrap().push((req_line, headers));
                let body =
                    r#"{"id":"pi_test_trace_123","object":"payment_intent","status":"succeeded"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nrequest-id: req_stripe_trace\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let client =
            StripeHttps::with_base_url("sk_test_1234567890abcdef", format!("http://{addr}"))
                .expect("construir StripeHttps com base_url de teste");

        // 1. Corte antecipado por Content-Length > 1 MiB.
        let oversized_cl = client
            .call(StripeCall::Retrieve {
                id: "pi_test_oversized_cl".into(),
            })
            .await;
        assert!(
            matches!(
                oversized_cl,
                Err(StripeError::Protocol("oversized provider response"))
            ),
            "Content-Length > 1 MiB deve ser rejeitado antes de alocar o corpo; erro obtido: {:?}",
            oversized_cl.err()
        );

        // 2. Corte incremental em stream chunked > 1 MiB.
        let oversized_chunked = client
            .call(StripeCall::Retrieve {
                id: "pi_test_oversized_chunked".into(),
            })
            .await;
        assert!(
            matches!(
                oversized_chunked,
                Err(StripeError::Protocol("oversized provider response"))
            ),
            "stream chunked > 1 MiB deve ser rejeitado de forma fail-closed; erro obtido: {:?}",
            oversized_chunked.err()
        );

        // 3 e 4. Propagação de traceparent e tracestate em Create e Retrieve.
        let expected_trace_id = "abcdef1234567890abcdef1234567890";
        let expected_tracestate = "arkhe=stripe-test";
        let mut incoming = HashMap::new();
        incoming.insert(
            "traceparent".to_string(),
            format!("00-{expected_trace_id}-00f067aa0ba902b7-01"),
        );
        incoming.insert("tracestate".to_string(), expected_tracestate.to_string());

        let create_span = tracing::info_span!("arkhe_ritual.stripe.create");
        arkhe_telemetry::restore_parent(&create_span, &incoming);
        let create_resp = client
            .call(StripeCall::Create {
                key: "arkhe-effect-v1-test".into(),
                amount: 50,
                currency: "usd".into(),
                effect: "aa".repeat(32),
                payload: "bb".repeat(32),
            })
            .instrument(create_span)
            .await
            .expect("chamada Create deve suceder");
        assert_eq!(create_resp.status, 200);

        let retrieve_span = tracing::info_span!("arkhe_ritual.stripe.retrieve");
        arkhe_telemetry::restore_parent(&retrieve_span, &incoming);
        let retrieve_resp = client
            .call(StripeCall::Retrieve {
                id: "pi_test_trace_123".into(),
            })
            .instrument(retrieve_span)
            .await
            .expect("chamada Retrieve deve suceder");
        assert_eq!(retrieve_resp.status, 200);

        server.await.unwrap();

        let recorded = captured.lock().unwrap();
        assert_eq!(
            recorded.len(),
            2,
            "esperadas 2 requisições (Create e Retrieve)"
        );
        for (req_line, headers) in recorded.iter() {
            let tp = headers.get("traceparent").cloned().unwrap_or_default();
            assert!(
                tp.starts_with(&format!("00-{expected_trace_id}-")),
                "StripeHttps::call ({req_line}) deve propagar traceparent W3C, obtido: {tp:?}"
            );
            assert_eq!(
                headers.get("tracestate").map(String::as_str),
                Some(expected_tracestate),
                "StripeHttps::call ({req_line}) deve propagar tracestate W3C"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stripe_https_ignores_env_proxy_and_rejects_duplicate_json_keys() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct ProxyEnvGuard {
            saved: Vec<(&'static str, Option<String>)>,
        }
        impl ProxyEnvGuard {
            fn set(proxy_url: &str) -> Self {
                let keys = [
                    "HTTP_PROXY",
                    "HTTPS_PROXY",
                    "ALL_PROXY",
                    "http_proxy",
                    "https_proxy",
                    "all_proxy",
                ];
                let saved = keys
                    .iter()
                    .map(|&k| (k, std::env::var(k).ok()))
                    .collect::<Vec<_>>();
                for &k in &keys {
                    std::env::set_var(k, proxy_url);
                }
                Self { saved }
            }
        }
        impl Drop for ProxyEnvGuard {
            fn drop(&mut self) {
                for (k, v) in &self.saved {
                    match v {
                        Some(val) => std::env::set_var(k, val),
                        None => std::env::remove_var(k),
                    }
                }
            }
        }

        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind honeypot proxy");
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_hits = Arc::new(AtomicUsize::new(0));
        let proxy_hits_bg = Arc::clone(&proxy_hits);
        let proxy_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = proxy_listener.accept().await {
                proxy_hits_bg.fetch_add(1, Ordering::SeqCst);
                let _ = read_http_request(&mut stream).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = stream.shutdown().await;
            }
        });
        let _proxy_env = ProxyEnvGuard::set(&format!("http://{proxy_addr}"));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock Stripe server");
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let responses = [
                r#"{"id":"pi_test_proxy_ok","object":"payment_intent","livemode":false,"status":"succeeded"}"#,
                r#"{"id":"pi_test_dup_123","object":"payment_intent","livemode":true,"livemode":false,"status":"succeeded"}"#,
            ];
            for body in responses {
                let (mut stream, _) = listener.accept().await.unwrap();
                let _ = read_http_request(&mut stream).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let client =
            StripeHttps::with_base_url("sk_test_1234567890abcdef", format!("http://{addr}"))
                .expect("construir StripeHttps com base_url de teste");

        let ok_resp = client
            .call(StripeCall::Retrieve {
                id: "pi_test_proxy_ok".into(),
            })
            .await
            .expect("StripeHttps deve ignorar HTTP_PROXY/HTTPS_PROXY e alcançar servidor direto");
        assert_eq!(ok_resp.status, 200);
        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            0,
            "nenhuma requisição Stripe deve ser desviada para proxy de ambiente"
        );

        let dup_resp = client
            .call(StripeCall::Retrieve {
                id: "pi_test_dup_123".into(),
            })
            .await;
        assert!(
            matches!(
                dup_resp,
                Err(StripeError::Protocol(
                    "invalid or duplicate-key JSON response"
                ))
            ),
            "resposta JSON com chave duplicada livemode deve falhar com StripeError::Protocol; obtido: {:?}",
            dup_resp.err()
        );
        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            0,
            "honeypot proxy não pode receber nenhuma requisição"
        );

        server.await.unwrap();
        proxy_task.abort();
    }
}

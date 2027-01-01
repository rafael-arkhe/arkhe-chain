//! Autenticação Keycloak OIDC e tokens internos cripto-ágeis PQC (`ML-DSA-65` /
//! híbrido `Ed25519+ML-DSA-65`). Nunca derivar tenant JWT a partir de cabeçalhos do chamador.
use arkhe_core::pqc_auth::{
    sign_hybrid_ed25519_ml_dsa_65, sign_ml_dsa_65, verify_hybrid_ed25519_ml_dsa_65,
    verify_ml_dsa_65, PqcAuthError, PqcAuthProfile, TokenAlg, FIPS204_CTX_AUTH_ASK_INTERNAL_V1,
    MLDSA65_PK_LEN, PQC_STRICT_CUTOFF_UNIX,
};
use axum::{
    extract::{Request, State},
    middleware::Next,
    response::Response,
};
use axum_keycloak_auth::{
    instance::{KeycloakAuthInstance, KeycloakConfig},
    layer::KeycloakAuthLayer,
    PassthroughMode, Url,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use serde::{Deserialize, Serialize};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Limite máximo de bytes aceito para o documento JSON de descoberta OIDC do Keycloak (`64 KiB`).
pub const MAX_OIDC_DISCOVERY_BODY_BYTES: usize = 64 * 1024;

/// Limite máximo de bytes aceito para o documento JSON de JWKS do Keycloak (`128 KiB`).
pub const MAX_JWKS_BODY_BYTES: usize = 128 * 1024;

fn apply_w3c_trace_headers(req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    arkhe_telemetry::apply_w3c_trace_headers(
        req,
        |builder, name| {
            builder
                .try_clone()
                .and_then(|cloned| cloned.build().ok())
                .is_some_and(|built| built.headers().contains_key(name))
        },
        |builder, name, value| builder.header(name, value),
    )
}

#[derive(Clone)]
pub struct Tenant(pub String);

#[derive(Clone, Deserialize)]
struct TenantClaims {
    tenant_id: Option<String>,
    nbf: Option<u64>,
}

/// Entrada JWK interna cripto-ágil (`ML-DSA-65` ou híbrido `Ed25519+ML-DSA-65`) para tokens internos do `arkhe-ask`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InternalPqcJwk {
    pub kid: String,
    pub alg: TokenAlg,
    #[serde(default)]
    pub ed25519_public_key_hex: Option<String>,
    pub ml_dsa_65_public_key_hex: String,
}

/// Configuração de verificação de tokens internos PQC/híbridos no `arkhe-ask`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InternalPqcAuthConfig {
    pub issuer: String,
    pub audience: String,
    pub jwks: Vec<InternalPqcJwk>,
}

/// Claims verificadas de um token JWT interno PQC/híbrido do `arkhe-ask`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InternalPqcClaims {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub tenant_id: String,
    pub typ: String,
    pub iat: i64,
    #[serde(default)]
    pub nbf: Option<i64>,
    pub exp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawJwtHeader {
    alg: String,
    #[serde(default)]
    typ: Option<String>,
    #[serde(default)]
    kid: Option<String>,
}

/// Emite um JWT interno `arkhe-ask` assinado em `Ed25519+ML-DSA-65` sob [`FIPS204_CTX_AUTH_ASK_INTERNAL_V1`].
pub fn sign_internal_pqc_jwt_hybrid(
    kid: &str,
    claims: &InternalPqcClaims,
    ed25519_seed: [u8; 32],
    mldsa65_sk: &[u8],
) -> Result<String, String> {
    let header = RawJwtHeader {
        alg: TokenAlg::HYBRID_ED25519_ML_DSA_65.jws_alg().to_string(),
        typ: Some("JWT".to_string()),
        kid: Some(kid.to_string()),
    };
    let h = B64URL.encode(serde_json::to_vec(&header).map_err(|e| e.to_string())?);
    let p = B64URL.encode(serde_json::to_vec(claims).map_err(|e| e.to_string())?);
    let input = format!("{h}.{p}");
    let sig = sign_hybrid_ed25519_ml_dsa_65(
        &ed25519_seed,
        mldsa65_sk,
        input.as_bytes(),
        FIPS204_CTX_AUTH_ASK_INTERNAL_V1,
    )
    .map_err(|e| format!("falha ao assinar JWT interno híbrido: {e}"))?;
    Ok(format!("{input}.{}", B64URL.encode(sig)))
}

/// Emite um JWT interno `arkhe-ask` assinado em `ML-DSA-65` puro sob [`FIPS204_CTX_AUTH_ASK_INTERNAL_V1`].
pub fn sign_internal_pqc_jwt_ml_dsa_65(
    kid: &str,
    claims: &InternalPqcClaims,
    mldsa65_sk: &[u8],
) -> Result<String, String> {
    let header = RawJwtHeader {
        alg: TokenAlg::ML_DSA_65.jws_alg().to_string(),
        typ: Some("JWT".to_string()),
        kid: Some(kid.to_string()),
    };
    let h = B64URL.encode(serde_json::to_vec(&header).map_err(|e| e.to_string())?);
    let p = B64URL.encode(serde_json::to_vec(claims).map_err(|e| e.to_string())?);
    let input = format!("{h}.{p}");
    let sig = sign_ml_dsa_65(
        mldsa65_sk,
        input.as_bytes(),
        FIPS204_CTX_AUTH_ASK_INTERNAL_V1,
    )
    .map_err(|e| format!("falha ao assinar JWT interno ML-DSA-65: {e}"))?;
    Ok(format!("{input}.{}", B64URL.encode(sig)))
}

/// Verifica um JWT interno PQC/híbrido do `arkhe-ask` em modo fail-closed.
pub fn verify_internal_pqc_jwt(
    raw: &str,
    cfg: &InternalPqcAuthConfig,
    profile: &PqcAuthProfile,
    now_unix: i64,
) -> Result<InternalPqcClaims, String> {
    let parts: Vec<&str> = raw.split('.').collect();
    if parts.len() != 3 {
        return Err("JWT interno malformado".into());
    }
    let header_bytes = B64URL
        .decode(parts[0])
        .map_err(|_| "base64url de cabeçalho JWT interno inválido")?;
    let header: RawJwtHeader = arkhe_core::canonical::from_strict_json_slice(&header_bytes)
        .map_err(|_| "cabeçalho JWT interno inválido")?;
    let alg = TokenAlg::from_jws_alg(&header.alg)
        .map_err(|_| format!("algoritmo JWT interno não suportado: {}", header.alg))?;
    if !alg.is_pqc_ready() {
        return Err("token interno exige algoritmo PQC (ML-DSA-65 ou Ed25519+ML-DSA-65)".into());
    }
    profile
        .enforce_algorithm(alg, Some(&cfg.issuer), now_unix)
        .map_err(|e| format!("política PQC rejeitou token interno: {e}"))?;
    let kid = header
        .kid
        .as_deref()
        .filter(|k| !k.trim().is_empty())
        .ok_or("kid ausente no token interno PQC")?;
    let jwk = cfg
        .jwks
        .iter()
        .find(|j| j.kid == kid && j.alg == alg)
        .ok_or_else(|| format!("kid interno PQC desconhecido: {kid}"))?;
    let pqc_pk = hex::decode(&jwk.ml_dsa_65_public_key_hex)
        .map_err(|_| "chave pública ML-DSA-65 interna em hex inválido")?;
    if pqc_pk.len() != MLDSA65_PK_LEN {
        return Err(format!(
            "chave pública ML-DSA-65 interna deve ter {MLDSA65_PK_LEN} bytes"
        ));
    }
    let sig_bytes = B64URL
        .decode(parts[2])
        .map_err(|_| "assinatura JWT interna em base64url inválido")?;
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    match alg {
        TokenAlg::ML_DSA_65 => verify_ml_dsa_65(
            &pqc_pk,
            signing_input.as_bytes(),
            &sig_bytes,
            FIPS204_CTX_AUTH_ASK_INTERNAL_V1,
        )
        .map_err(|e| format!("falha na verificação ML-DSA-65 interna: {e}"))?,
        TokenAlg::HYBRID_ED25519_ML_DSA_65 => {
            let ed_hex = jwk
                .ed25519_public_key_hex
                .as_deref()
                .ok_or("chave pública Ed25519 ausente no JWK híbrido interno")?;
            let ed_bytes =
                hex::decode(ed_hex).map_err(|_| "chave pública Ed25519 interna em hex inválido")?;
            let ed_pk: [u8; 32] = ed_bytes
                .try_into()
                .map_err(|_| "chave pública Ed25519 interna deve ter 32 bytes")?;
            verify_hybrid_ed25519_ml_dsa_65(
                &ed_pk,
                &pqc_pk,
                signing_input.as_bytes(),
                &sig_bytes,
                FIPS204_CTX_AUTH_ASK_INTERNAL_V1,
            )
            .map_err(|e| format!("falha na verificação híbrida interna: {e}"))?;
        }
        _ => return Err("algoritmo não PQC rejeitado no verificador interno".into()),
    }
    let payload_bytes = B64URL
        .decode(parts[1])
        .map_err(|_| "payload JWT interno em base64url inválido")?;
    let claims: InternalPqcClaims = arkhe_core::canonical::from_strict_json_slice(&payload_bytes)
        .map_err(|_| "claims JWT internas inválidas")?;
    if claims.iss != cfg.issuer
        || claims.aud != cfg.audience
        || claims.sub.trim().is_empty()
        || claims.tenant_id.trim().is_empty()
        || claims.typ != "Bearer"
    {
        return Err("claims de emissor/audiência/tenant/typ do token interno inválidas".into());
    }
    if claims.exp <= now_unix || claims.iat > now_unix || claims.nbf.is_some_and(|n| n > now_unix) {
        return Err("token interno PQC expirado ou ainda não válido".into());
    }
    Ok(claims)
}

/// Avalia a política PQC para o algoritmo declarado no cabeçalho de um token JWT bruto,
/// impondo rejeição fail-closed para `RS256` fora da allowlist externa, após a janela de
/// depreciação ou sob `pqc_strict`.
pub fn evaluate_token_alg_policy(
    raw_jwt: &str,
    expected_external_issuer: &str,
    profile: &PqcAuthProfile,
    now_unix: i64,
) -> Result<TokenAlg, PqcAuthError> {
    let header_b64 = raw_jwt
        .split('.')
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| PqcAuthError::UnsupportedAlgorithm("malformed_jwt".into()))?;
    let header_bytes = B64URL
        .decode(header_b64)
        .map_err(|_| PqcAuthError::UnsupportedAlgorithm("invalid_header_b64".into()))?;
    let header: RawJwtHeader = arkhe_core::canonical::from_strict_json_slice(&header_bytes)
        .map_err(|_| PqcAuthError::UnsupportedAlgorithm("invalid_header_json".into()))?;
    let alg = TokenAlg::from_jws_alg(&header.alg)?;
    profile.enforce_algorithm(alg, Some(expected_external_issuer), now_unix)?;
    Ok(alg)
}

#[derive(Clone)]
pub struct KeycloakAuth {
    validator: Arc<KeycloakAuthLayer<String, TenantClaims>>,
    issuer: String,
    pqc_profile: PqcAuthProfile,
    internal_pqc: Option<Arc<InternalPqcAuthConfig>>,
}

impl KeycloakAuth {
    pub async fn connect(server: &str, realm: &str, audience: &str) -> Result<Self, String> {
        Self::connect_with_policy(server, realm, audience, true).await
    }

    /// Conecta ao servidor Keycloak validando a URL de saída e realizando preflight
    /// da descoberta OIDC/JWKS com [`crate::build_egress_client`] (`SafeEgressResolver` + `Policy::none()`).
    pub async fn connect_with_policy(
        server: &str,
        realm: &str,
        audience: &str,
        allow_loopback: bool,
    ) -> Result<Self, String> {
        if realm.trim().is_empty() || audience.trim().is_empty() {
            return Err("Keycloak realm and audience are required".into());
        }
        let validated = crate::validate_outbound_url(server, allow_loopback)
            .map_err(|e| format!("invalid KEYCLOAK_URL: {e}"))?;
        let server = Url::parse(validated.as_str()).map_err(|_| "invalid KEYCLOAK_URL")?;
        let issuer = format!("{}/realms/{realm}", server.as_str().trim_end_matches('/'));

        // Preflight fail-closed com SafeEgressResolver e Policy::none() antes de iniciar
        // o cliente interno do `axum-keycloak-auth`, mitigando DNS rebinding e redirects.
        let egress = crate::build_egress_client(Duration::from_secs(10), allow_loopback, None)?;
        let discovery_url = format!("{issuer}/.well-known/openid-configuration");
        let discovery_resp = apply_w3c_trace_headers(egress.get(&discovery_url))
            .send()
            .await
            .map_err(|e| format!("falha na descoberta OIDC segura do Keycloak: {e}"))?;
        if discovery_resp.status().is_redirection() {
            return Err("Keycloak OIDC discovery redirecionou (bloqueado por Policy::none)".into());
        }
        if !discovery_resp.status().is_success() {
            return Err(format!(
                "Keycloak OIDC discovery retornou status {}",
                discovery_resp.status()
            ));
        }
        let discovery_bytes =
            crate::custody_client::read_bounded_body(discovery_resp, MAX_OIDC_DISCOVERY_BODY_BYTES)
                .await
                .map_err(|e| format!("resposta de descoberta OIDC do Keycloak rejeitada: {e}"))?;
        let discovery_json =
            arkhe_verify_core::parse_json_value_no_duplicate_keys(&discovery_bytes)
                .map_err(|e| format!("JSON inválido na descoberta OIDC do Keycloak: {e}"))?;
        let jwks_uri = discovery_json
            .get("jwks_uri")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| "descoberta OIDC do Keycloak sem jwks_uri válida".to_string())?;
        crate::validate_outbound_url(jwks_uri, allow_loopback)
            .map_err(|e| format!("jwks_uri do Keycloak rejeitada: {e}"))?;
        let jwks_resp = apply_w3c_trace_headers(egress.get(jwks_uri))
            .send()
            .await
            .map_err(|e| format!("falha ao validar jwks_uri do Keycloak: {e}"))?;
        if jwks_resp.status().is_redirection() {
            return Err("Keycloak jwks_uri redirecionou (bloqueado por Policy::none)".into());
        }
        if !jwks_resp.status().is_success() {
            return Err(format!(
                "Keycloak jwks_uri retornou status {}",
                jwks_resp.status()
            ));
        }
        let jwks_bytes = crate::custody_client::read_bounded_body(jwks_resp, MAX_JWKS_BODY_BYTES)
            .await
            .map_err(|e| format!("resposta JWKS do Keycloak rejeitada: {e}"))?;
        let jwks_json = arkhe_verify_core::parse_json_value_no_duplicate_keys(&jwks_bytes)
            .map_err(|e| format!("JSON inválido na resposta JWKS do Keycloak: {e}"))?;
        let has_non_empty_keys = jwks_json
            .get("keys")
            .and_then(|v| v.as_array())
            .is_some_and(|keys| !keys.is_empty());
        if !has_non_empty_keys {
            return Err("resposta JWKS do Keycloak sem array 'keys' não vazio".into());
        }

        let instance = Arc::new(KeycloakAuthInstance::new(
            KeycloakConfig::builder()
                .server(server)
                .realm(realm.to_string())
                .retry((2, 1))
                .build(),
        ));
        tokio::time::timeout(Duration::from_secs(15), async {
            while !instance.is_operational().await {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .map_err(|_| "Keycloak discovery did not become operational")?;
        let validator = KeycloakAuthLayer::<String, TenantClaims>::builder()
            .instance(instance)
            .passthrough_mode(PassthroughMode::Block)
            .persist_raw_claims(true)
            .expected_audiences(vec![audience.to_string()])
            .build();
        let pqc_profile =
            PqcAuthProfile::with_external_rs256_idp(issuer.clone(), PQC_STRICT_CUTOFF_UNIX);
        Ok(Self {
            validator: Arc::new(validator),
            issuer,
            pqc_profile,
            internal_pqc: None,
        })
    }

    /// Sobrescreve o perfil de política PQC (por exemplo [`PqcAuthProfile::pqc_strict`] pós-2028).
    pub fn with_pqc_profile(mut self, profile: PqcAuthProfile) -> Self {
        self.pqc_profile = profile;
        self
    }

    /// Habilita verificação de tokens internos `ML-DSA-65` e híbridos `Ed25519+ML-DSA-65`.
    pub fn with_internal_pqc_auth(mut self, config: InternalPqcAuthConfig) -> Self {
        self.internal_pqc = Some(Arc::new(config));
        self
    }

    pub async fn from_env() -> Result<Self, String> {
        let required = |name| {
            std::env::var(name)
                .ok()
                .filter(|v| !v.trim().is_empty())
                .ok_or_else(|| format!("{name} is required"))
        };
        let url = required("KEYCLOAK_URL")?;
        let allow_loopback = crate::allow_loopback_upstreams_from_env();
        Self::connect_with_policy(
            &url,
            &required("KEYCLOAK_REALM")?,
            &required("KEYCLOAK_AUDIENCE")?,
            allow_loopback,
        )
        .await
    }
}

pub async fn authenticate(
    State(auth): State<KeycloakAuth>,
    mut request: Request,
    next: Next,
) -> Response {
    let unauthorized = || {
        arkhe_runtime::http_error::ProblemDetails::new(
            axum::http::StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Autenticação obrigatória ou token inválido.",
        )
        .with_extension("error", serde_json::Value::String("unauthorized".into()))
        .into_response_with_headers(&[(
            axum::http::header::WWW_AUTHENTICATE,
            axum::http::HeaderValue::from_static("Bearer"),
        )])
    };
    let Some(raw) = request
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|v| !v.is_empty())
    else {
        return unauthorized();
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let now_i64 = i64::try_from(now).unwrap_or(i64::MAX);

    let Ok(alg) = evaluate_token_alg_policy(raw, &auth.issuer, &auth.pqc_profile, now_i64) else {
        return unauthorized();
    };

    if alg.is_pqc_ready() {
        let Some(internal_cfg) = auth.internal_pqc.as_deref() else {
            return unauthorized();
        };
        let Ok(internal_claims) =
            verify_internal_pqc_jwt(raw, internal_cfg, &auth.pqc_profile, now_i64)
        else {
            return unauthorized();
        };
        request
            .extensions_mut()
            .insert(Tenant(internal_claims.tenant_id));
        return next.run(request).await;
    }

    let Ok(Ok((claims, token))) = tokio::time::timeout(
        Duration::from_secs(10),
        auth.validator.validate_raw_token(raw),
    )
    .await
    else {
        return unauthorized();
    };
    // 0.8.1 verifies signature/audience/expiry, but does not enforce issuer or nbf.
    if token.issuer != auth.issuer
        || token.subject.trim().is_empty()
        || token.extra.nbf.is_some_and(|nbf| nbf > now)
        || claims
            .as_ref()
            .and_then(|c| c.get("typ"))
            .and_then(|v| v.as_str())
            != Some("Bearer")
    {
        return unauthorized();
    }
    let Some(tenant) = token.extra.tenant_id.filter(|t| !t.trim().is_empty()) else {
        return unauthorized();
    };
    request.extensions_mut().insert(Tenant(tenant));
    next.run(request).await
}

/// Explicitly opted-in development/test identity only.
pub async fn dev_identity(mut request: Request, next: Next) -> Response {
    let tenant = request
        .headers()
        .get("x-tenant-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    request.extensions_mut().insert(Tenant(tenant));
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tracing::Instrument;

    fn valid_oidc_metadata(server: &str) -> String {
        serde_json::json!({
            "issuer": format!("{server}/realms/test"),
            "authorization_endpoint": format!("{server}/auth"),
            "jwks_uri": format!("{server}/keys"),
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"]
        })
        .to_string()
    }

    fn is_valid_w3c_traceparent(value: &str) -> bool {
        let parts: Vec<&str> = value.split('-').collect();
        if parts.len() != 4 {
            return false;
        }
        parts[0] == "00"
            && parts[1].len() == 32
            && parts[1].bytes().all(|b| b.is_ascii_hexdigit())
            && parts[2].len() == 16
            && parts[2].bytes().all(|b| b.is_ascii_hexdigit())
            && parts[3].len() == 2
            && parts[3].bytes().all(|b| b.is_ascii_hexdigit())
    }

    async fn read_http_head(
        stream: &mut tokio::net::TcpStream,
    ) -> (String, HashMap<String, String>) {
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        while !raw.windows(4).any(|w| w == b"\r\n\r\n") && raw.len() < 16 * 1024 {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => raw.extend_from_slice(&buf[..n]),
            }
        }
        let text = String::from_utf8_lossy(&raw);
        let head = text.split("\r\n\r\n").next().unwrap_or("");
        let mut lines = head.lines();
        let request_line = lines.next().unwrap_or("").to_string();
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        (request_line, headers)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connect_with_policy_rejects_oversized_oidc_discovery_body() {
        let jwks = include_str!("../tests/fixtures/jwks.json");

        for (label, use_content_length) in [("content-length", true), ("chunked-stream", false)] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind mock OIDC oversized");
            let server_url = format!("http://{}", listener.local_addr().unwrap());
            let valid_json = valid_oidc_metadata(&server_url);
            let pad_len = (MAX_OIDC_DISCOVERY_BODY_BYTES + 1).saturating_sub(valid_json.len());
            let oversized_body = format!("{}{valid_json}", " ".repeat(pad_len)).into_bytes();
            assert_eq!(oversized_body.len(), MAX_OIDC_DISCOVERY_BODY_BYTES + 1);

            let jwks_bytes = jwks.as_bytes().to_vec();
            let server = tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let payload = oversized_body.clone();
                    let jwks_body = jwks_bytes.clone();
                    tokio::spawn(async move {
                        let (request_line, _) = read_http_head(&mut stream).await;
                        if request_line.starts_with("GET /keys ") {
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                jwks_body.len()
                            );
                            if stream.write_all(head.as_bytes()).await.is_ok() {
                                let _ = stream.write_all(&jwks_body).await;
                            }
                            return;
                        }
                        if use_content_length {
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                payload.len()
                            );
                            if stream.write_all(head.as_bytes()).await.is_ok() {
                                let _ = stream.write_all(&payload).await;
                            }
                        } else {
                            let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                            if stream.write_all(head.as_bytes()).await.is_ok() {
                                for chunk in payload.chunks(16 * 1024) {
                                    let chunk_head = format!("{:x}\r\n", chunk.len());
                                    if stream.write_all(chunk_head.as_bytes()).await.is_err()
                                        || stream.write_all(chunk).await.is_err()
                                        || stream.write_all(b"\r\n").await.is_err()
                                    {
                                        break;
                                    }
                                }
                                let _ = stream.write_all(b"0\r\n\r\n").await;
                            }
                        }
                    });
                }
            });

            let err = match KeycloakAuth::connect_with_policy(&server_url, "test", "arkhe-ask", true)
                .await
            {
                Ok(_) => panic!(
                    "KeycloakAuth::connect_with_policy ({label}) deve rejeitar corpo de descoberta OIDC acima de MAX_OIDC_DISCOVERY_BODY_BYTES"
                ),
                Err(err) => err,
            };
            assert!(
                err.contains("exceeds maximum allowed size"),
                "KeycloakAuth::connect_with_policy ({label}) deve falhar fechado por excesso de tamanho, obtido: {err}"
            );

            server.abort();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connect_with_policy_propagates_w3c_traceparent_header() {
        static TELEMETRY_INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
        TELEMETRY_INIT
            .get_or_init(|| async {
                let _ = arkhe_telemetry::init("arkhe-ask-auth-test", "info").await;
            })
            .await;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock OIDC W3C");
        let server_url = format!("http://{}", listener.local_addr().unwrap());
        let discovery_body = valid_oidc_metadata(&server_url).into_bytes();
        let jwks_body = include_str!("../tests/fixtures/jwks.json")
            .as_bytes()
            .to_vec();

        type CapturedRequests = Arc<Mutex<Vec<(String, HashMap<String, String>)>>>;
        let captured: CapturedRequests = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured);

        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let captured = Arc::clone(&captured_clone);
                let discovery = discovery_body.clone();
                let jwks = jwks_body.clone();
                tokio::spawn(async move {
                    let (request_line, headers) = read_http_head(&mut stream).await;
                    captured
                        .lock()
                        .unwrap()
                        .push((request_line.clone(), headers));
                    let body = if request_line.starts_with("GET /keys ") {
                        &jwks
                    } else {
                        &discovery
                    };
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    if stream.write_all(head.as_bytes()).await.is_ok() {
                        let _ = stream.write_all(body).await;
                    }
                });
            }
        });

        let expected_trace_id = "0123456789abcdef0123456789abcdef";
        let expected_tracestate = "arkhe=oidc-discovery";
        let mut incoming = HashMap::new();
        incoming.insert(
            "traceparent".to_string(),
            format!("00-{expected_trace_id}-00f067aa0ba902b7-01"),
        );
        incoming.insert("tracestate".to_string(), expected_tracestate.to_string());
        let span = tracing::info_span!("arkhe_ask.auth.oidc_discovery");
        arkhe_telemetry::restore_parent(&span, &incoming);

        let result = KeycloakAuth::connect_with_policy(&server_url, "test", "arkhe-ask", true)
            .instrument(span)
            .await;
        assert!(
            result.is_ok(),
            "KeycloakAuth::connect_with_policy deve suceder contra mock OIDC local"
        );
        server.abort();

        let requests = captured.lock().unwrap();
        let (_, discovery_headers) = requests
            .iter()
            .find(|(line, _)| {
                line.starts_with("GET /realms/test/.well-known/openid-configuration ")
            })
            .expect("mock OIDC deve receber requisição GET /.well-known/openid-configuration");
        let tp = discovery_headers
            .get("traceparent")
            .cloned()
            .unwrap_or_default();
        assert!(
            is_valid_w3c_traceparent(&tp) && tp.starts_with(&format!("00-{expected_trace_id}-")),
            "descoberta OIDC deve propagar header W3C traceparent válido (00-<32-hex>-<16-hex>-<2-hex>), obtido: {tp:?}"
        );
        assert_eq!(
            discovery_headers.get("tracestate").map(String::as_str),
            Some(expected_tracestate),
            "descoberta OIDC deve propagar header W3C tracestate"
        );
    }

    async fn spawn_mock_oidc_server(
        discovery_body: Vec<u8>,
        jwks_body: Vec<u8>,
        jwks_chunked: bool,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock OIDC server");
        let server_url = format!("http://{}", listener.local_addr().unwrap());
        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let discovery = discovery_body.clone();
                let jwks = jwks_body.clone();
                tokio::spawn(async move {
                    let (request_line, _) = read_http_head(&mut stream).await;
                    if request_line.starts_with("GET /keys ") {
                        if jwks_chunked {
                            let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                            if stream.write_all(head.as_bytes()).await.is_ok() {
                                for chunk in jwks.chunks(16 * 1024) {
                                    let chunk_head = format!("{:x}\r\n", chunk.len());
                                    if stream.write_all(chunk_head.as_bytes()).await.is_err()
                                        || stream.write_all(chunk).await.is_err()
                                        || stream.write_all(b"\r\n").await.is_err()
                                    {
                                        break;
                                    }
                                }
                                let _ = stream.write_all(b"0\r\n\r\n").await;
                            }
                        } else {
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                jwks.len()
                            );
                            if stream.write_all(head.as_bytes()).await.is_ok() {
                                let _ = stream.write_all(&jwks).await;
                            }
                        }
                    } else {
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            discovery.len()
                        );
                        if stream.write_all(head.as_bytes()).await.is_ok() {
                            let _ = stream.write_all(&discovery).await;
                        }
                    }
                });
            }
        });
        (server_url, handle)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connect_with_policy_rejects_duplicate_keys_in_oidc_discovery() {
        let jwks = include_str!("../tests/fixtures/jwks.json")
            .as_bytes()
            .to_vec();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock OIDC duplicate keys");
        let server_url = format!("http://{}", listener.local_addr().unwrap());
        let dup_discovery = format!(
            r#"{{"issuer":"{server_url}/realms/test","jwks_uri":"{server_url}/keys","jwks_uri":"{server_url}/keys"}}"#
        )
        .into_bytes();

        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let discovery = dup_discovery.clone();
                let jwks_body = jwks.clone();
                tokio::spawn(async move {
                    let (request_line, _) = read_http_head(&mut stream).await;
                    let body = if request_line.starts_with("GET /keys ") {
                        &jwks_body
                    } else {
                        &discovery
                    };
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    if stream.write_all(head.as_bytes()).await.is_ok() {
                        let _ = stream.write_all(body).await;
                    }
                });
            }
        });

        let err = KeycloakAuth::connect_with_policy(&server_url, "test", "arkhe-ask", true)
            .await
            .err()
            .expect("openid-configuration com chaves duplicadas deve ser rejeitado");
        assert!(
            err.contains("duplicate JSON object key"),
            "erro deve sinalizar chave JSON duplicada na descoberta OIDC, obtido: {err}"
        );
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connect_with_policy_rejects_duplicate_jwks_uri_keys() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock OIDC duplicate keys");
        let server_url = format!("http://{}", listener.local_addr().unwrap());
        let duplicate_discovery = format!(
            r#"{{"issuer":"{server_url}/realms/test","authorization_endpoint":"{server_url}/auth","jwks_uri":"http://169.254.169.254/keys","jwks_uri":"{server_url}/keys","response_types_supported":["code"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"]}}"#
        )
        .into_bytes();
        let jwks_body = include_str!("../tests/fixtures/jwks.json")
            .as_bytes()
            .to_vec();

        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let discovery = duplicate_discovery.clone();
                let jwks = jwks_body.clone();
                tokio::spawn(async move {
                    let (request_line, _) = read_http_head(&mut stream).await;
                    let body = if request_line.starts_with("GET /keys ") {
                        &jwks
                    } else {
                        &discovery
                    };
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    if stream.write_all(head.as_bytes()).await.is_ok() {
                        let _ = stream.write_all(body).await;
                    }
                });
            }
        });

        let err = match KeycloakAuth::connect_with_policy(&server_url, "test", "arkhe-ask", true)
            .await
        {
            Ok(_) => panic!(
                "KeycloakAuth::connect_with_policy deve rejeitar chaves jwks_uri duplicadas no documento OIDC"
            ),
            Err(err) => err,
        };
        assert!(
            err.contains("duplicate JSON object key") && err.contains("jwks_uri"),
            "KeycloakAuth::connect_with_policy deve falhar fechado em chave jwks_uri duplicada (F0.1), obtido: {err}"
        );

        server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connect_with_policy_rejects_oidc_discovery_without_valid_jwks_uri() {
        let jwks = include_str!("../tests/fixtures/jwks.json")
            .as_bytes()
            .to_vec();
        let cases = [
            ("ausente", r#"{"issuer":"http://127.0.0.1/realms/test"}"#),
            (
                "vazia",
                r#"{"issuer":"http://127.0.0.1/realms/test","jwks_uri":"   "}"#,
            ),
            (
                "tipo-invalido",
                r#"{"issuer":"http://127.0.0.1/realms/test","jwks_uri":123}"#,
            ),
        ];

        for (label, discovery_json) in cases {
            let (server_url, server) =
                spawn_mock_oidc_server(discovery_json.as_bytes().to_vec(), jwks.clone(), false)
                    .await;
            let err = KeycloakAuth::connect_with_policy(&server_url, "test", "arkhe-ask", true)
                .await
                .err()
                .unwrap_or_else(|| {
                    panic!("openid-configuration sem jwks_uri válida ({label}) deve ser rejeitado")
                });
            assert!(
                err.contains("sem jwks_uri válida"),
                "erro ({label}) deve rejeitar ausência de jwks_uri válida, obtido: {err}"
            );
            server.abort();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connect_with_policy_rejects_missing_or_empty_jwks_uri() {
        for (label, jwks_uri_value) in [
            ("missing", None),
            ("empty", Some(serde_json::Value::String(String::new()))),
            (
                "whitespace",
                Some(serde_json::Value::String("   ".to_string())),
            ),
            ("null", Some(serde_json::Value::Null)),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind mock OIDC missing jwks_uri");
            let server_url = format!("http://{}", listener.local_addr().unwrap());

            let mut metadata = serde_json::json!({
                "issuer": format!("{server_url}/realms/test"),
                "authorization_endpoint": format!("{server_url}/auth"),
                "response_types_supported": ["code"],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["RS256"]
            });
            if let Some(value) = jwks_uri_value {
                metadata
                    .as_object_mut()
                    .expect("metadata JSON deve ser objeto")
                    .insert("jwks_uri".to_string(), value);
            }
            let discovery_body = metadata.to_string().into_bytes();

            let server = tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let discovery = discovery_body.clone();
                    tokio::spawn(async move {
                        let _ = read_http_head(&mut stream).await;
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            discovery.len()
                        );
                        if stream.write_all(head.as_bytes()).await.is_ok() {
                            let _ = stream.write_all(&discovery).await;
                        }
                    });
                }
            });

            let err =
                match KeycloakAuth::connect_with_policy(&server_url, "test", "arkhe-ask", true)
                    .await
                {
                    Ok(_) => panic!(
                        "KeycloakAuth::connect_with_policy ({label}) deve rejeitar descoberta OIDC sem jwks_uri válida"
                    ),
                    Err(err) => err,
                };
            assert!(
                err.contains("descoberta OIDC do Keycloak sem jwks_uri válida"),
                "KeycloakAuth::connect_with_policy ({label}) deve falhar fechado quando jwks_uri está ausente ou vazia, obtido: {err}"
            );

            server.abort();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connect_with_policy_rejects_duplicate_keys_in_jwks_body() {
        let cases = [
            (
                "top-level",
                r#"{"keys":[{"kty":"RSA","kid":"k1"}],"keys":[{"kty":"RSA","kid":"k2"}]}"#,
            ),
            (
                "nested-jwk",
                r#"{"keys":[{"kty":"RSA","kid":"k1","kid":"k2","n":"abc","e":"AQAB"}]}"#,
            ),
        ];

        for (label, jwks_json) in cases {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind mock OIDC duplicate JWKS");
            let server_url = format!("http://{}", listener.local_addr().unwrap());
            let discovery = valid_oidc_metadata(&server_url).into_bytes();
            let jwks = jwks_json.as_bytes().to_vec();

            let server = tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let discovery = discovery.clone();
                    let jwks = jwks.clone();
                    tokio::spawn(async move {
                        let (request_line, _) = read_http_head(&mut stream).await;
                        let body = if request_line.starts_with("GET /keys ") {
                            &jwks
                        } else {
                            &discovery
                        };
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        if stream.write_all(head.as_bytes()).await.is_ok() {
                            let _ = stream.write_all(body).await;
                        }
                    });
                }
            });

            let err = KeycloakAuth::connect_with_policy(&server_url, "test", "arkhe-ask", true)
                .await
                .err()
                .unwrap_or_else(|| {
                    panic!("JWKS com chaves duplicadas ({label}) deve ser rejeitado")
                });
            assert!(
                err.contains("duplicate JSON object key"),
                "erro ({label}) deve sinalizar chave JSON duplicada no JWKS, obtido: {err}"
            );
            server.abort();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connect_with_policy_rejects_jwks_without_non_empty_keys_array() {
        let cases = [
            ("vazio", r#"{"keys":[]}"#),
            ("ausente", r#"{}"#),
            ("nao-array", r#"{"keys":{}}"#),
        ];

        for (label, jwks_json) in cases {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind mock OIDC invalid JWKS keys");
            let server_url = format!("http://{}", listener.local_addr().unwrap());
            let discovery = valid_oidc_metadata(&server_url).into_bytes();
            let jwks = jwks_json.as_bytes().to_vec();

            let server = tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let discovery = discovery.clone();
                    let jwks = jwks.clone();
                    tokio::spawn(async move {
                        let (request_line, _) = read_http_head(&mut stream).await;
                        let body = if request_line.starts_with("GET /keys ") {
                            &jwks
                        } else {
                            &discovery
                        };
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        if stream.write_all(head.as_bytes()).await.is_ok() {
                            let _ = stream.write_all(body).await;
                        }
                    });
                }
            });

            let err = KeycloakAuth::connect_with_policy(&server_url, "test", "arkhe-ask", true)
                .await
                .err()
                .unwrap_or_else(|| {
                    panic!("JWKS sem array 'keys' não vazio ({label}) deve ser rejeitado")
                });
            assert!(
                err.contains("sem array 'keys' não vazio"),
                "erro ({label}) deve rejeitar JWKS sem array 'keys' não vazio, obtido: {err}"
            );
            server.abort();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connect_with_policy_rejects_oversized_jwks_body() {
        let valid_jwks = include_str!("../tests/fixtures/jwks.json");
        let pad_len = (MAX_JWKS_BODY_BYTES + 1).saturating_sub(valid_jwks.len());
        let oversized_jwks = format!("{}{valid_jwks}", " ".repeat(pad_len)).into_bytes();
        assert_eq!(oversized_jwks.len(), MAX_JWKS_BODY_BYTES + 1);

        for (label, chunked) in [("content-length", false), ("chunked-stream", true)] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind mock OIDC oversized JWKS");
            let server_url = format!("http://{}", listener.local_addr().unwrap());
            let discovery = valid_oidc_metadata(&server_url).into_bytes();
            let jwks = oversized_jwks.clone();

            let server = tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let discovery = discovery.clone();
                    let jwks = jwks.clone();
                    tokio::spawn(async move {
                        let (request_line, _) = read_http_head(&mut stream).await;
                        if request_line.starts_with("GET /keys ") {
                            if chunked {
                                let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                                if stream.write_all(head.as_bytes()).await.is_ok() {
                                    for chunk in jwks.chunks(16 * 1024) {
                                        let chunk_head = format!("{:x}\r\n", chunk.len());
                                        if stream.write_all(chunk_head.as_bytes()).await.is_err()
                                            || stream.write_all(chunk).await.is_err()
                                            || stream.write_all(b"\r\n").await.is_err()
                                        {
                                            break;
                                        }
                                    }
                                    let _ = stream.write_all(b"0\r\n\r\n").await;
                                }
                            } else {
                                let head = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    jwks.len()
                                );
                                if stream.write_all(head.as_bytes()).await.is_ok() {
                                    let _ = stream.write_all(&jwks).await;
                                }
                            }
                        } else {
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                discovery.len()
                            );
                            if stream.write_all(head.as_bytes()).await.is_ok() {
                                let _ = stream.write_all(&discovery).await;
                            }
                        }
                    });
                }
            });

            let err = KeycloakAuth::connect_with_policy(&server_url, "test", "arkhe-ask", true)
                .await
                .err()
                .unwrap_or_else(|| {
                    panic!(
                        "KeycloakAuth::connect_with_policy ({label}) deve rejeitar corpo JWKS acima de MAX_JWKS_BODY_BYTES"
                    )
                });
            assert!(
                err.contains("exceeds maximum allowed size"),
                "KeycloakAuth::connect_with_policy ({label}) deve falhar fechado por excesso de tamanho no JWKS, obtido: {err}"
            );
            server.abort();
        }
    }

    #[test]
    fn internal_pqc_tokens_and_rs256_external_idp_guard_enforce_fail_closed() {
        let ed_seed = [0x81u8; 32];
        let ed_pk_hex = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&ed_seed)
                .verifying_key()
                .to_bytes(),
        );
        let (pqc_pk, pqc_sk) = arkhe_core::pqc_auth::keygen_ml_dsa_65_from_seed(&[0x82u8; 32]);
        let pqc_pk_hex = hex::encode(&pqc_pk);

        let cfg = InternalPqcAuthConfig {
            issuer: "https://internal.arkhe.cloud".into(),
            audience: "arkhe-ask".into(),
            jwks: vec![
                InternalPqcJwk {
                    kid: "ask-hybrid-1".into(),
                    alg: TokenAlg::HYBRID_ED25519_ML_DSA_65,
                    ed25519_public_key_hex: Some(ed_pk_hex),
                    ml_dsa_65_public_key_hex: pqc_pk_hex.clone(),
                },
                InternalPqcJwk {
                    kid: "ask-mldsa-1".into(),
                    alg: TokenAlg::ML_DSA_65,
                    ed25519_public_key_hex: None,
                    ml_dsa_65_public_key_hex: pqc_pk_hex,
                },
            ],
        };
        let now_post_2028 = PQC_STRICT_CUTOFF_UNIX + 60;
        let claims = InternalPqcClaims {
            iss: cfg.issuer.clone(),
            aud: cfg.audience.clone(),
            sub: "svc-worker-1".into(),
            tenant_id: "tenant-acme".into(),
            typ: "Bearer".into(),
            iat: now_post_2028 - 10,
            nbf: Some(now_post_2028 - 10),
            exp: now_post_2028 + 300,
        };
        let strict = PqcAuthProfile::pqc_strict();

        let hybrid_tok =
            sign_internal_pqc_jwt_hybrid("ask-hybrid-1", &claims, ed_seed, &pqc_sk).unwrap();
        assert_eq!(
            verify_internal_pqc_jwt(&hybrid_tok, &cfg, &strict, now_post_2028).unwrap(),
            claims
        );
        let mldsa_tok = sign_internal_pqc_jwt_ml_dsa_65("ask-mldsa-1", &claims, &pqc_sk).unwrap();
        assert_eq!(
            verify_internal_pqc_jwt(&mldsa_tok, &cfg, &strict, now_post_2028).unwrap(),
            claims
        );

        // Construir cabeçalho RS256 legado para validar a guarda de allowlist/janela/pqc_strict.
        let rs256_header = B64URL.encode(br#"{"alg":"RS256","typ":"JWT","kid":"kc-1"}"#);
        let rs256_jwt = format!("{rs256_header}.e30.c2ln");
        let kc_issuer = "https://keycloak.arkhe.internal/realms/prod";
        let transitional =
            PqcAuthProfile::with_external_rs256_idp(kc_issuer, PQC_STRICT_CUTOFF_UNIX);

        // Pré-2028 + IdP na allowlist -> permitido em modo transicional.
        assert_eq!(
            evaluate_token_alg_policy(
                &rs256_jwt,
                kc_issuer,
                &transitional,
                PQC_STRICT_CUTOFF_UNIX - 60,
            ),
            Ok(TokenAlg::RS256_EXTERNAL_IDP_TRANSITIONAL)
        );
        // Fora da allowlist -> rejeitado fail-closed.
        assert!(matches!(
            evaluate_token_alg_policy(
                &rs256_jwt,
                "https://rogue-idp.example/realms/prod",
                &transitional,
                PQC_STRICT_CUTOFF_UNIX - 60,
            ),
            Err(PqcAuthError::ExternalIdpNotAllowlisted { .. })
        ));
        // Pós-2028 (janela expirada) -> rejeitado fail-closed.
        assert!(matches!(
            evaluate_token_alg_policy(&rs256_jwt, kc_issuer, &transitional, now_post_2028),
            Err(PqcAuthError::TransitionalWindowExpired { .. })
        ));
        // Sob pqc_strict -> rejeitado fail-closed mesmo pré-2028.
        assert!(matches!(
            evaluate_token_alg_policy(&rs256_jwt, kc_issuer, &strict, PQC_STRICT_CUTOFF_UNIX - 60,),
            Err(PqcAuthError::LegacyAlgorithmRejected { .. })
        ));
    }
}

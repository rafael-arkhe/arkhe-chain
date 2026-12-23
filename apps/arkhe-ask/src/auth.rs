//! Keycloak authentication. Never derive a JWT tenant from caller headers.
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
use serde::Deserialize;
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Clone)]
pub struct Tenant(pub String);

#[derive(Clone, Deserialize)]
struct TenantClaims {
    tenant_id: Option<String>,
    nbf: Option<u64>,
}

#[derive(Clone)]
pub struct KeycloakAuth {
    validator: Arc<KeycloakAuthLayer<String, TenantClaims>>,
    issuer: String,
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
        let discovery_resp = egress
            .get(&discovery_url)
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
        let discovery_json: serde_json::Value = discovery_resp
            .json()
            .await
            .map_err(|e| format!("JSON inválido na descoberta OIDC do Keycloak: {e}"))?;
        if let Some(jwks_uri) = discovery_json.get("jwks_uri").and_then(|v| v.as_str()) {
            crate::validate_outbound_url(jwks_uri, allow_loopback)
                .map_err(|e| format!("jwks_uri do Keycloak rejeitada: {e}"))?;
            let jwks_resp = egress
                .get(jwks_uri)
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
        Ok(Self {
            validator: Arc::new(validator),
            issuer,
        })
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
    let Ok(Ok((claims, token))) = tokio::time::timeout(
        Duration::from_secs(10),
        auth.validator.validate_raw_token(raw),
    )
    .await
    else {
        return unauthorized();
    };
    // 0.8.1 verifies signature/audience/expiry, but does not enforce issuer or nbf.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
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

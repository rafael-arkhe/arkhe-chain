//! Camada MCP canônica sobre `rmcp` para `arkhe-provenance-mcp` (stdio e Streamable HTTP).
//!
//! Mantém a superfície MCP estritamente isolada dos endpoints REST `/v1/verify`,
//! `/v1/auth/*` e `/v1/billing/*`, delegando toda a verificação criptográfica ao
//! motor canônico `judge` (`arkhe-verify-core` + `arkhe-verify-primitives`).

use crate::{judge, VerifyRequest};
use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock, ErrorCode},
    tool, tool_router,
    transport::{
        stdio,
        streamable_http_server::{
            session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
        },
    },
    ErrorData, ServiceExt,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Argumentos da ferramenta MCP `verify_receipt`.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VerifyReceiptToolArgs {
    /// Recibo `arkhe-receipt/v1` em formato JSON.
    pub receipt: Value,
    /// Arquivo de confiança (`Trust`) fornecido pelo chamador.
    pub trust: Value,
    /// Propósito esperado do recibo.
    pub expect_purpose: Option<String>,
    /// Identificador opcional de tenant para roster multi-tenant (P-05).
    #[serde(default)]
    pub tenant: Option<String>,
    #[serde(default)]
    pub subject_sha256: Option<String>,
    #[serde(default)]
    pub policy_sha256: Option<String>,
    #[serde(default)]
    pub admission_id: Option<String>,
    #[serde(default)]
    pub commit_id: Option<String>,
    #[serde(default)]
    pub artifact_sha256: Option<String>,
    #[serde(default)]
    pub model_sha256: Option<String>,
    #[serde(default)]
    pub data_sha256: Option<String>,
    #[serde(default)]
    pub pipeline_sha256: Option<String>,
    #[serde(default)]
    pub plan_sha256: Option<String>,
    #[serde(default)]
    pub output_sha256: Option<String>,
    #[serde(default)]
    pub action_id: Option<String>,
    #[serde(default)]
    pub invariant: Option<Value>,
    #[serde(default)]
    pub expect_invariant: Option<String>,
    #[serde(default)]
    pub expect_invariant_version: Option<String>,
    #[serde(default)]
    pub anchor_checkpoint: Option<Value>,
    #[serde(default)]
    pub anchor_inclusion: Option<Value>,
    #[serde(default)]
    pub pqc_envelope: Option<Value>,
}

/// Servidor MCP sem estado do `arkhe-provenance-mcp` sobre `rmcp`.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProvenanceMcpServer;

impl ProvenanceMcpServer {
    pub const fn new() -> Self {
        Self
    }
}

#[tool_router(server_handler)]
impl ProvenanceMcpServer {
    #[tool(
        name = "verify_receipt",
        description = "Recomputa um arkhe-receipt/v1 contra o trust fornecido pelo chamador via arkhe-verify-core e arkhe-verify-primitives. PASS não autoriza efeito nem representa pagamento."
    )]
    async fn verify_receipt(
        &self,
        Parameters(args): Parameters<VerifyReceiptToolArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let raw = serde_json::to_value(args).map_err(|err| {
            ErrorData::new(
                ErrorCode(-32602),
                format!("falha ao serializar argumentos de verify_receipt: {err}"),
                None,
            )
        })?;
        let request: VerifyRequest = serde_json::from_value(raw).map_err(|err| {
            ErrorData::new(
                ErrorCode(-32602),
                format!("parâmetros inválidos para verify_receipt: {err}"),
                None,
            )
        })?;
        let verdict = judge(&request);
        let text = serde_json::to_string(&verdict).map_err(|err| {
            ErrorData::new(
                ErrorCode(-32603),
                format!("falha ao serializar veredito: {err}"),
                None,
            )
        })?;
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }
}

/// Serve o gateway MCP canônico em stdio utilizando `rmcp::transport::stdio()`.
pub async fn serve_rmcp_stdio() -> anyhow::Result<()> {
    let service = ProvenanceMcpServer::new().serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
}

/// Constrói o serviço `rmcp` Streamable HTTP para montagem isolada em `/mcp`.
pub fn streamable_http_service() -> StreamableHttpService<ProvenanceMcpServer, LocalSessionManager> {
    let config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true);
    StreamableHttpService::new(
        || Ok(ProvenanceMcpServer::new()),
        LocalSessionManager::default().into(),
        config,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{router_with, AppState};
    use axum::{
        body::Body,
        http::{header, Request, StatusCode},
    };
    use futures_util::TryStreamExt as _;
    use serde_json::json;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tower::ServiceExt as _;

    #[test]
    fn tool_router_registers_verify_receipt_with_schema() {
        let router = ProvenanceMcpServer::tool_router();
        let tool = router
            .get("verify_receipt")
            .expect("verify_receipt deve estar registrada no roteador rmcp");
        let props = tool
            .input_schema
            .get("properties")
            .and_then(Value::as_object)
            .expect("schema JSON de verify_receipt deve declarar properties");
        assert!(props.contains_key("receipt"));
        assert!(props.contains_key("trust"));
        assert!(props.contains_key("expect_purpose"));
    }

    #[tokio::test]
    async fn rmcp_streamable_http_handshake_works_and_rest_routes_stay_isolated() {
        let app = router_with(AppState::default());

        let init_body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "contract-test", "version": "0.1.0" }
            }
        })
        .to_string();

        let init_resp = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ACCEPT, "application/json, text/event-stream")
                    .body(Body::from(init_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = init_resp.status();
        let session_id = init_resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let chunks: Vec<_> = init_resp
            .into_body()
            .into_data_stream()
            .try_collect()
            .await
            .unwrap();
        let init_bytes: Vec<u8> = chunks.into_iter().flat_map(|b| b.to_vec()).collect();
        assert_eq!(
            status,
            StatusCode::OK,
            "unexpected /mcp status: {}",
            String::from_utf8_lossy(&init_bytes)
        );
        let init_json: Value = serde_json::from_slice(&init_bytes).unwrap();
        assert!(init_json.pointer("/result/capabilities/tools").is_some());

        // REST endpoints remain intact and separate from MCP.
        let health_resp = app
            .clone()
            .oneshot(Request::get("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(health_resp.status(), StatusCode::OK);

        let plans_resp = app
            .oneshot(Request::get("/v1/billing/plans").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(plans_resp.status(), StatusCode::OK);
        let _ = session_id;
    }

    #[tokio::test]
    async fn rmcp_stdio_duplex_handshake_and_tools_list() {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let server_task = tokio::spawn(async move {
            let service = ProvenanceMcpServer::new().serve(server_io).await.unwrap();
            let _ = service.waiting().await;
        });

        let (reader, mut writer) = tokio::io::split(client_io);
        let mut lines = BufReader::new(reader);

        let init = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "stdio-test", "version": "0.1.0" }
            }
        });
        writer
            .write_all(format!("{init}\n").as_bytes())
            .await
            .unwrap();
        writer.flush().await.unwrap();

        let mut line = String::new();
        lines.read_line(&mut line).await.unwrap();
        let init_resp: Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(init_resp["id"], 1);
        assert!(init_resp.pointer("/result/capabilities/tools").is_some());

        let initialized = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        });
        writer
            .write_all(format!("{initialized}\n").as_bytes())
            .await
            .unwrap();

        let list_tools = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        });
        writer
            .write_all(format!("{list_tools}\n").as_bytes())
            .await
            .unwrap();
        writer.flush().await.unwrap();

        line.clear();
        lines.read_line(&mut line).await.unwrap();
        let list_resp: Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(list_resp["id"], 2);
        let tools = list_resp
            .pointer("/result/tools")
            .and_then(Value::as_array)
            .expect("tools/list deve retornar array de ferramentas");
        assert!(tools.iter().any(|t| t["name"] == "verify_receipt"));

        drop(writer);
        drop(lines);
        let _ = server_task.await;
    }
}

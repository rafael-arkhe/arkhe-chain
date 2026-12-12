use arkhe_ai_mcp::rpc::handle_rpc;
use axum::{
    extract::Json,
    routing::{get, post},
    Router,
};
use serde_json::{json, Value};

#[tokio::main]
async fn main() {
    let app = Router::new()
        .route("/health", get(|| async { "OK" }))
        .route("/mcp", post(mcp));
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8081").await.unwrap();
    println!("arkhe-mcp running on port 8081");
    axum::serve(listener, app).await.unwrap();
}

async fn mcp(Json(body): Json<Value>) -> Json<Value> {
    let raw = body.to_string();
    match serde_json::from_str(&handle_rpc(&raw)) {
        Ok(value) => Json(value),
        Err(_) => Json(json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": {"code": -32603, "message": "internal error"}
        })),
    }
}

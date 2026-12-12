use arkhe_os_core::status::component_status;
use axum::{routing::get, Json, Router};

#[tokio::main]
async fn main() {
    let app = Router::new()
        .route("/health", get(|| async { "OK" }))
        .route("/status", get(|| async { Json(component_status()) }));
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await.unwrap();
    println!("arkhe-os running on port 8080");
    axum::serve(listener, app).await.unwrap();
}

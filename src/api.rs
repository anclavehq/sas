//! HTTP control server (axum), Gluetun-compatible format.
//! Default port :8000. Key field is `public_ip`.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;
use tokio::sync::mpsc;

use crate::state::{SharedState, VERSION};

pub fn router(state: SharedState, rotation_tx: Arc<mpsc::Sender<()>>) -> Router {
    let tx = Arc::clone(&rotation_tx);
    Router::new()
        .route("/v1/publicip/ip", get(publicip))
        .route("/v1/vpn/status", get(vpn_status))
        .route("/v1/openvpn/status", get(vpn_status))
        .route("/version", get(version))
        .route("/health", get(health))
        .route(
            "/v1/vpn/rotate",
            post(move || {
                let tx = Arc::clone(&tx);
                async move {
                    tx.try_send(()).ok();
                    StatusCode::NO_CONTENT
                }
            }),
        )
        .with_state(state)
}

/// 503 when no public IP is available — tools that poll this endpoint use the 503
/// to go fail-closed themselves.
async fn publicip(State(state): State<SharedState>) -> impl IntoResponse {
    match state.cached_ip().await {
        Some(ip) => (StatusCode::OK, Json(ip)).into_response(),
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "public_ip": "" })),
        )
            .into_response(),
    }
}

async fn vpn_status(State(state): State<SharedState>) -> impl IntoResponse {
    let status = if state.is_running().await { "running" } else { "stopped" };
    let endpoint = state.current_endpoint().await.map(|ip| ip.to_string());
    Json(json!({ "status": status, "endpoint": endpoint }))
}

async fn version() -> impl IntoResponse {
    Json(json!({ "version": VERSION }))
}

async fn health(State(state): State<SharedState>) -> impl IntoResponse {
    let healthy = state.is_running().await && state.cached_ip().await.is_some();
    if healthy {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

pub async fn serve(bind: SocketAddr, state: SharedState, rotation_tx: Arc<mpsc::Sender<()>>) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(%bind, "control server listening");
    axum::serve(listener, router(state, rotation_tx)).await?;
    Ok(())
}

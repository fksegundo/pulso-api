//! Contatos: verificação de números (`usync`), foto de perfil e assinatura de presença.

use axum::extract::{Path, State};
use axum::http::header;
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use utoipa::ToSchema;

use crate::auth::Auth;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

#[derive(Deserialize, ToSchema)]
pub struct CheckNumbers {
    /// Phone numbers or JIDs to check on WhatsApp (max 50 per request).
    #[schema(example = json!(["5511999999999", "5511888888888"]))]
    pub numbers: Vec<String>,
}

#[utoipa::path(
    post, path = "/instances/{id}/contacts/check", request_body = CheckNumbers,
    summary = "Check WhatsApp numbers",
    description = "Queries WhatsApp (`usync`) to check whether phone numbers are registered and returns their canonical JIDs (including Brazilian 9th-digit normalization). **Scope:** `messages:read`.",
    params(("id" = String, Path, description = "Instance id")),
    responses((status = 200, description = "Per-number registration results")),
    tag = "contacts", security(("bearer" = ["messages:read"]), ("api_key" = []))
)]
pub async fn check_numbers(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
    Json(body): Json<CheckNumbers>,
) -> ApiResult<Json<Value>> {
    auth.require("messages:read")?;
    if body.numbers.is_empty() || body.numbers.len() > 50 {
        return Err(ApiError::bad_request("informe entre 1 e 50 números"));
    }
    let handle = state.instance(&auth, &id)?;
    let found = handle
        .backend
        .check_numbers(&body.numbers)
        .await
        .map_err(|e| ApiError::upstream(e.to_string()))?;
    let items: Vec<Value> = body
        .numbers
        .iter()
        .map(|n| {
            let hit = found
                .iter()
                .find(|f| f.contains(n.trim_start_matches('+')) || *f == n);
            json!({"query": n, "exists": hit.is_some(), "jid": hit})
        })
        .collect();
    Ok(Json(json!({"results": items})))
}

#[utoipa::path(
    get, path = "/instances/{id}/contacts/{jid}/avatar",
    summary = "Fetch contact or group avatar",
    description = "Returns the JPEG profile picture of a contact or group. Returns 404 when the contact has no public avatar. **Scope:** `messages:read`.",
    params(("id" = String, Path, description = "Instance id"), ("jid" = String, Path, description = "Contact or group JID")),
    responses(
        (status = 200, description = "JPEG avatar bytes", content_type = "image/jpeg"),
        (status = 404, description = "No avatar available"),
    ),
    tag = "contacts", security(("bearer" = ["messages:read"]), ("api_key" = []))
)]
pub async fn avatar(
    State(state): State<AppState>,
    auth: Auth,
    Path((id, jid)): Path<(String, String)>,
) -> ApiResult<impl IntoResponse> {
    auth.require("messages:read")?;
    let handle = state.instance(&auth, &id)?;
    let path = handle
        .backend
        .download_avatar(&jid)
        .await
        .map_err(|e| ApiError::upstream(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("contato sem foto de perfil"))?;
    let bytes = std::fs::read(&path).map_err(|e| {
        tracing::error!("ler avatar {path}: {e}");
        ApiError::internal("falha ao ler avatar em disco")
    })?;
    Ok(([(header::CONTENT_TYPE, "image/jpeg")], bytes))
}

#[utoipa::path(
    post, path = "/instances/{id}/contacts/{jid}/presence",
    summary = "Subscribe to contact presence",
    description = "Subscribes to online/typing presence updates for a contact so `presence` events arrive over SSE and webhooks. **Scope:** `messages:read`.",
    params(("id" = String, Path, description = "Instance id"), ("jid" = String, Path, description = "Contact JID")),
    responses((status = 200, description = "Presence subscribed")),
    tag = "contacts", security(("bearer" = ["messages:read"]), ("api_key" = []))
)]
pub async fn subscribe_presence(
    State(state): State<AppState>,
    auth: Auth,
    Path((id, jid)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    auth.require("messages:read")?;
    let handle = state.instance(&auth, &id)?;
    let Some(client) = handle.backend.as_whatsapp() else {
        return Err(ApiError::unprocessable(
            "presença granulada não existe no telegram",
        ));
    };
    let parsed: rz_client::Jid = jid
        .trim()
        .parse()
        .map_err(|_| ApiError::bad_request(format!("jid inválido: {jid}")))?;
    rz_client::subscribe_presence(client, &parsed)
        .await
        .map_err(|e| ApiError::upstream(e.to_string()))?;
    Ok(Json(json!({"subscribed": true})))
}

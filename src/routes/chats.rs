//! Leitura de conversas e histórico persistido no store da instância.

use axum::extract::{Path, Query, State};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::Auth;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

fn store_err(e: rz_store::StoreError) -> ApiError {
    ApiError::internal(format!("store: {e}"))
}

#[utoipa::path(
    get, path = "/instances/{id}/chats",
    responses((status = 200, description = "Conversas (ordenadas por pin/recência)")),
    tag = "chats", security(("bearer" = ["messages:read"]), ("api_key" = []))
)]
pub async fn list(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    auth.require("messages:read")?;
    let handle = state.instance(&auth, &id)?;
    let chats = handle.store.list_chats().map_err(store_err)?;
    Ok(Json(json!({"chats": chats})))
}

#[derive(Deserialize, utoipa::IntoParams)]
pub struct MessagesQuery {
    pub limit: Option<u32>,
    /// unix epoch — só mensagens anteriores
    pub before: Option<i64>,
}

#[utoipa::path(
    get, path = "/instances/{id}/chats/{jid}/messages", params(MessagesQuery),
    responses((status = 200, description = "Mensagens da conversa, mais novas primeiro")),
    tag = "chats", security(("bearer" = ["messages:read"]), ("api_key" = []))
)]
pub async fn messages(
    State(state): State<AppState>,
    auth: Auth,
    Path((id, jid)): Path<(String, String)>,
    Query(q): Query<MessagesQuery>,
) -> ApiResult<Json<Value>> {
    auth.require("messages:read")?;
    let handle = state.instance(&auth, &id)?;
    let msgs = handle
        .store
        .messages_for_chat(&jid, q.limit.unwrap_or(50).min(500), q.before)
        .map_err(store_err)?;
    Ok(Json(json!({"messages": msgs})))
}

#[derive(Deserialize, utoipa::IntoParams)]
pub struct SearchQuery {
    pub q: String,
    pub chat: Option<String>,
    pub limit: Option<u32>,
}

#[utoipa::path(
    get, path = "/instances/{id}/messages/search", params(SearchQuery),
    responses((status = 200, description = "Mensagens encontradas")),
    tag = "chats", security(("bearer" = ["messages:read"]), ("api_key" = []))
)]
pub async fn search(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
    Query(q): Query<SearchQuery>,
) -> ApiResult<Json<Value>> {
    auth.require("messages:read")?;
    let handle = state.instance(&auth, &id)?;
    let limit = q.limit.unwrap_or(20).min(200);
    let msgs = match &q.chat {
        Some(chat) => handle
            .store
            .search_messages_in_chat(chat, &q.q, limit)
            .map_err(store_err)?,
        None => handle
            .store
            .search_messages(&q.q, limit)
            .map_err(store_err)?,
    };
    Ok(Json(json!({"messages": msgs})))
}

#[utoipa::path(
    post, path = "/instances/{id}/chats/{jid}/backfill",
    responses((status = 200, description = "History sync sob demanda solicitado")),
    tag = "chats", security(("bearer" = ["messages:read"]), ("api_key" = []))
)]
pub async fn backfill(
    State(state): State<AppState>,
    auth: Auth,
    Path((id, jid)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    auth.require("messages:read")?;
    let handle = state.instance(&auth, &id)?;
    let msgs = handle
        .store
        .messages_for_chat(&jid, 40, None)
        .map_err(store_err)?;
    let oldest = msgs
        .last()
        .ok_or_else(|| ApiError::conflict("chat sem mensagem âncora para backfill"))?;
    rz_client::history::request_history_on_demand(
        &handle.client,
        &jid,
        &oldest.msg_id,
        oldest.from_me,
        oldest.ts,
        50,
    )
    .await
    .map_err(|e| ApiError::upstream(e.to_string()))?;
    Ok(Json(json!({"requested": true})))
}

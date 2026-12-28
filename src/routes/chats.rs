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
    summary = "List chats",
    description = "Returns the instance's conversations from the local store, pinned first then most recent. Each summary carries the JID, display name, last message preview, unread count and timestamps. Populated by the initial pairing sync and by live traffic. **Scope:** `messages:read`.",
    params(("id" = String, Path, description = "Instance id")),
    responses((status = 200, description = "Chats ordered by pin/recency")),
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
    /// Page size (default 50, max 500).
    pub limit: Option<u32>,
    /// Unix epoch — only messages older than this (pagination cursor).
    pub before: Option<i64>,
}

#[utoipa::path(
    get, path = "/instances/{id}/chats/{jid}/messages", params(MessagesQuery),
    summary = "Read chat history",
    description = "Paginated local history of one conversation, newest first. Use the oldest returned message's timestamp as the `before` cursor for the next page. History depth depends on what the phone synced at pairing plus what arrived since; use `POST .../backfill` to pull more from the phone. **Scope:** `messages:read`.",
    params(("id" = String, Path, description = "Instance id"), ("jid" = String, Path, description = "Chat JID (`...@s.whatsapp.net` or `...@g.us`)")),
    responses((status = 200, description = "Chat messages, newest first")),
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
    /// FTS5 query text (`word`, `"exact phrase"`, `foo AND bar`).
    pub q: String,
    /// Restrict the search to one chat JID.
    pub chat: Option<String>,
    /// Max results (default 20, max 200).
    pub limit: Option<u32>,
}

#[utoipa::path(
    get, path = "/instances/{id}/messages/search", params(SearchQuery),
    summary = "Search messages (FTS5)",
    description = "Full-text search over locally stored messages using SQLite FTS5 — optionally restricted to a single chat. Only message text is indexed, never media contents. **Scope:** `messages:read`.",
    params(("id" = String, Path, description = "Instance id")),
    responses((status = 200, description = "Matching messages")),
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
    summary = "Request on-demand backfill",
    description = "Asks the paired phone for ~50 older messages of this chat (WhatsApp `HISTORY_SYNC_ON_DEMAND`). Requires at least one locally stored message to anchor the request — brand-new empty chats cannot be backfilled.\n\
\n\
The response only confirms the request was sent; the actual history arrives asynchronously as `message` events (and lands in the store) seconds to minutes later, depending on the phone being awake. **Scope:** `messages:read`.",
    params(("id" = String, Path, description = "Instance id"), ("jid" = String, Path, description = "Chat JID")),
    responses(
        (status = 200, description = "On-demand history sync requested"),
        (status = 409, description = "Chat has no anchor message"),
    ),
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

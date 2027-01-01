//! Leitura de conversas e histórico persistido no store da instância.

use axum::extract::{Path, Query, State};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::Auth;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

fn store_err(e: rz_store::StoreError) -> ApiError {
    tracing::error!("erro de store: {e}");
    let msg = e.to_string();
    if msg.contains("fts5:") || msg.contains("MATCH") {
        return ApiError::bad_request("consulta de busca inválida");
    }
    ApiError::internal("erro interno ao acessar armazenamento local")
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
    match handle.backend.as_whatsapp() {
        Some(client) => {
            let msgs = handle
                .store
                .messages_for_chat(&jid, 40, None)
                .map_err(store_err)?;
            let oldest = msgs
                .last()
                .ok_or_else(|| ApiError::conflict("chat sem mensagem âncora para backfill"))?;
            rz_client::history::request_history_on_demand(
                client,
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
        None => {
            // telegram pagina a nuvem diretamente — sem âncora nem telefone
            let n = handle
                .backend
                .backfill(&jid, 50)
                .await
                .map_err(|e| ApiError::upstream(e.to_string()))?;
            Ok(Json(json!({"requested": true, "imported": n})))
        }
    }
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct MarkRead {
    /// Message IDs to mark as read.
    #[schema(example = json!(["3EB0A1B2C3"]))]
    pub ids: Vec<String>,
    /// Sender JID (required when marking messages in a group chat).
    pub sender: Option<String>,
}

#[utoipa::path(
    post, path = "/instances/{id}/chats/{jid}/read", request_body = MarkRead,
    summary = "Mark messages as read",
    description = "Sends read receipts (`type=read`) for the given message IDs in a chat. **Scope:** `messages:send`.",
    params(("id" = String, Path, description = "Instance id"), ("jid" = String, Path, description = "Chat JID")),
    responses((status = 200, description = "Read receipt sent")),
    tag = "chats", security(("bearer" = ["messages:send"]), ("api_key" = []))
)]
pub async fn mark_read(
    State(state): State<AppState>,
    auth: Auth,
    Path((id, jid)): Path<(String, String)>,
    Json(body): Json<MarkRead>,
) -> ApiResult<Json<Value>> {
    auth.require("messages:send")?;
    if body.ids.is_empty() {
        return Err(ApiError::bad_request("informe ao menos um msg_id"));
    }
    let handle = state.instance(&auth, &id)?;
    handle
        .backend
        .mark_read(&jid, &body.ids)
        .await
        .map_err(|e| ApiError::upstream(e.to_string()))?;
    Ok(Json(json!({"ok": true})))
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct TypingState {
    /// Chat state: `composing`, `paused` or `recording`.
    #[schema(example = "composing")]
    pub state: String,
}

#[utoipa::path(
    post, path = "/instances/{id}/chats/{jid}/typing", request_body = TypingState,
    summary = "Send typing or recording indicator",
    description = "Sends a live chatstate indicator (`composing`, `paused` or `recording`) to a chat. **Scope:** `messages:send`.",
    params(("id" = String, Path, description = "Instance id"), ("jid" = String, Path, description = "Chat JID")),
    responses((status = 200, description = "Chatstate sent")),
    tag = "chats", security(("bearer" = ["messages:send"]), ("api_key" = []))
)]
pub async fn typing(
    State(state): State<AppState>,
    auth: Auth,
    Path((id, jid)): Path<(String, String)>,
    Json(body): Json<TypingState>,
) -> ApiResult<Json<Value>> {
    auth.require("messages:send")?;
    if !matches!(body.state.as_str(), "composing" | "paused" | "recording") {
        return Err(ApiError::bad_request(
            "state deve ser composing, paused ou recording",
        ));
    }
    let handle = state.instance(&auth, &id)?;
    if body.state == "paused" {
        // paused é a ausência de indicador — ambas as plataformas expiram sozinhas
        return Ok(Json(json!({"ok": true})));
    }
    handle
        .backend
        .set_typing(&jid, body.state == "recording")
        .await
        .map_err(|e| ApiError::upstream(e.to_string()))?;
    Ok(Json(json!({"ok": true})))
}

#[utoipa::path(
    get, path = "/instances/{id}/messages/{msg_id}/media",
    summary = "Download received media",
    description = "Returns the decrypted media file stored locally for a message. Returns 404 when the message has no media or has not been downloaded yet. **Scope:** `messages:read`.",
    params(("id" = String, Path, description = "Instance id"), ("msg_id" = String, Path, description = "Message ID")),
    responses(
        (status = 200, description = "Decrypted media bytes"),
        (status = 404, description = "Message or media file not found"),
    ),
    tag = "chats", security(("bearer" = ["messages:read"]), ("api_key" = []))
)]
pub async fn download_media(
    State(state): State<AppState>,
    auth: Auth,
    Path((id, msg_id)): Path<(String, String)>,
) -> ApiResult<impl axum::response::IntoResponse> {
    auth.require("messages:read")?;
    let handle = state.instance(&auth, &id)?;
    let msg = handle
        .store
        .message_by_id(&msg_id)
        .map_err(store_err)?
        .ok_or_else(|| ApiError::not_found("mensagem não encontrada"))?;
    let path_str = msg
        .media_path
        .ok_or_else(|| ApiError::not_found("mensagem sem mídia baixada"))?;
    let canonical = std::fs::canonicalize(&path_str)
        .map_err(|_| ApiError::not_found("arquivo de mídia não encontrado em disco"))?;
    let allowed = std::fs::canonicalize(handle.dir.join("media")).ok();
    let inside = allowed
        .as_ref()
        .is_some_and(|base| canonical.starts_with(base));
    if !inside {
        return Err(ApiError::not_found("arquivo de mídia indisponível"));
    }
    let bytes = std::fs::read(&canonical).map_err(|e| {
        tracing::error!("ler mídia {canonical:?}: {e}");
        ApiError::internal("falha ao ler arquivo de mídia")
    })?;
    let mime = mime_guess::from_path(&canonical)
        .first_raw()
        .unwrap_or("application/octet-stream");
    Ok(([(axum::http::header::CONTENT_TYPE, mime)], bytes))
}

// ----------------------------------------------------------------------
// Visão unificada multi-instância — agrega conversas e busca de todas as
// instâncias que a credencial enxerga, marcando plataforma e origem.
// ----------------------------------------------------------------------

/// Ids das instâncias visíveis para a credencial (admin vê todas).
fn visible_instances(state: &AppState, auth: &Auth) -> ApiResult<Vec<crate::db::InstanceRow>> {
    let rows = state.db.list_instances()?;
    Ok(rows
        .into_iter()
        .filter(|r| {
            auth.grant.scopes.iter().any(|s| s == "admin")
                || auth.grant.instances.iter().any(|i| i == "*" || i == &r.id)
        })
        .collect())
}

#[utoipa::path(
    get, path = "/chats",
    summary = "List chats across all instances",
    description = "Unified inbox: merges the conversation lists of every instance the credential can access — WhatsApp and Telegram side by side. Each entry carries `instance` and `platform` so clients can route follow-up calls to the right instance. **Scope:** `messages:read`.",
    responses((status = 200, description = "Chats merged across instances, most recent first")),
    tag = "chats", security(("bearer" = ["messages:read"]), ("api_key" = []))
)]
pub async fn list_all(State(state): State<AppState>, auth: Auth) -> ApiResult<Json<Value>> {
    auth.require("messages:read")?;
    let mut all: Vec<Value> = Vec::new();
    for row in visible_instances(&state, &auth)? {
        let Ok(handle) = state.manager.ensure(&row) else {
            continue; // instância com flock em outro processo não derruba a listagem
        };
        let Ok(chats) = handle.store.list_chats() else {
            continue;
        };
        for chat in chats {
            let mut v = serde_json::to_value(&chat).unwrap_or(Value::Null);
            if let Some(obj) = v.as_object_mut() {
                obj.insert("instance".into(), json!(row.id));
                obj.insert("platform".into(), json!(row.platform));
                if let Some(label) = &row.label {
                    obj.insert("instance_label".into(), json!(label));
                }
            }
            all.push(v);
        }
    }
    // mais recentes primeiro — pin só ordena dentro de cada instância
    all.sort_by_key(|c| std::cmp::Reverse(c.get("last_ts").and_then(|t| t.as_i64()).unwrap_or(0)));
    Ok(Json(json!({"chats": all})))
}

#[derive(Deserialize, utoipa::IntoParams)]
pub struct GlobalSearchQuery {
    /// FTS5 query text.
    pub q: String,
    /// Max results per instance (default 20, max 100).
    pub limit: Option<u32>,
}

#[utoipa::path(
    get, path = "/messages/search", params(GlobalSearchQuery),
    summary = "Search messages across all instances",
    description = "Full-text search aggregated over every instance the credential can access. Results carry `instance` and `platform` for routing. **Scope:** `messages:read`.",
    responses((status = 200, description = "Matching messages across instances")),
    tag = "chats", security(("bearer" = ["messages:read"]), ("api_key" = []))
)]
pub async fn search_all(
    State(state): State<AppState>,
    auth: Auth,
    Query(q): Query<GlobalSearchQuery>,
) -> ApiResult<Json<Value>> {
    auth.require("messages:read")?;
    let limit = q.limit.unwrap_or(20).min(100);
    let mut all: Vec<Value> = Vec::new();
    for row in visible_instances(&state, &auth)? {
        let Ok(handle) = state.manager.ensure(&row) else {
            continue;
        };
        let msgs = match handle.store.search_messages(&q.q, limit) {
            Ok(m) => m,
            Err(e) => {
                // consulta inválida deve falhar cedo em vez de esvaziar o agregado
                if e.to_string().contains("fts5:") || e.to_string().contains("MATCH") {
                    return Err(ApiError::bad_request("consulta de busca inválida"));
                }
                continue;
            }
        };
        for msg in msgs {
            let mut v = serde_json::to_value(&msg).unwrap_or(Value::Null);
            if let Some(obj) = v.as_object_mut() {
                obj.insert("instance".into(), json!(row.id));
                obj.insert("platform".into(), json!(row.platform));
            }
            all.push(v);
        }
    }
    all.sort_by_key(|m| std::cmp::Reverse(m.get("ts").and_then(|t| t.as_i64()).unwrap_or(0)));
    Ok(Json(json!({"messages": all})))
}

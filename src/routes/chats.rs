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

fn enrich_chat(
    store: &rz_store::Store,
    chat: &rz_store::ChatSummary,
    extra: Option<(&str, &str, Option<&str>)>,
) -> Value {
    let mut v = serde_json::to_value(chat).unwrap_or(Value::Null);
    if let Some(obj) = v.as_object_mut() {
        let (_, mute_until) = store.chat_meta(&chat.jid).unwrap_or((false, 0));
        let read_only = store.chat_is_read_only(&chat.jid);
        obj.insert("mute_until".into(), json!(mute_until));
        obj.insert("read_only".into(), json!(read_only));
        if let Some((inst, platform, label)) = extra {
            obj.insert("instance".into(), json!(inst));
            obj.insert("platform".into(), json!(platform));
            if let Some(l) = label {
                obj.insert("instance_label".into(), json!(l));
            }
        }
    }
    v
}

fn message_mentions(
    store: &rz_store::Store,
    platform: rz_hub::Platform,
    m: &rz_store::StoredMessage,
) -> Vec<String> {
    match platform {
        rz_hub::Platform::WhatsApp => m
            .raw
            .as_deref()
            .map(rz_client::extract_mentioned_jids)
            .unwrap_or_default(),
        rz_hub::Platform::Telegram => {
            let key = format!("tg:mentions:{}:{}", m.chat_jid, m.msg_id);
            store
                .kv_get(&key)
                .ok()
                .flatten()
                .and_then(|bytes| serde_json::from_slice::<Vec<(i32, i32, String)>>(&bytes).ok())
                .map(|pairs| pairs.into_iter().map(|(_, _, pk)| pk).collect())
                .unwrap_or_default()
        }
    }
}

#[utoipa::path(
    get, path = "/instances/{id}/chats",
    summary = "List chats",
    description = "Returns the instance's conversations from the local store, pinned first then most recent. Each summary carries the JID, display name, unread count, pin/mute metadata (`pinned`, `mute_until`), `read_only` flag and timestamps. **Scope:** `messages:read`.",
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
    let enriched: Vec<Value> = chats
        .iter()
        .map(|c| enrich_chat(&handle.store, c, None))
        .collect();
    Ok(Json(json!({"chats": enriched})))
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
    let items: Vec<Value> = msgs
        .iter()
        .map(|m| {
            let mut v = serde_json::to_value(m).unwrap_or(Value::Null);
            let mentions = message_mentions(&handle.store, handle.platform, m);
            if !mentions.is_empty() {
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("mentions".into(), json!(mentions));
                }
            }
            v
        })
        .collect();
    Ok(Json(json!({"messages": items})))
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
            if jid.ends_with("@newsletter") {
                let n = client
                    .fetch_newsletter_messages(&jid, 50)
                    .await
                    .map_err(|e| ApiError::upstream(e.to_string()))?;
                return Ok(Json(json!({"requested": true, "imported": n})));
            }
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
            // telegram pagina a nuvem diretamente a partir do msg_id mais antigo local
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

#[derive(Deserialize, utoipa::ToSchema)]
pub struct PinChat {
    /// `true` to pin the chat at the top, `false` to unpin.
    pub pinned: bool,
}

#[utoipa::path(
    patch, path = "/instances/{id}/chats/{jid}/pin", request_body = PinChat,
    summary = "Pin or unpin a chat",
    description = "Updates the pinned state locally and syncs remotely when supported by the platform (Telegram). **Scope:** `messages:send`.",
    params(("id" = String, Path, description = "Instance id"), ("jid" = String, Path, description = "Chat JID or Telegram peer key")),
    responses((status = 200, description = "Pin state updated")),
    tag = "chats", security(("bearer" = ["messages:send"]), ("api_key" = []))
)]
pub async fn set_pin(
    State(state): State<AppState>,
    auth: Auth,
    Path((id, jid)): Path<(String, String)>,
    Json(body): Json<PinChat>,
) -> ApiResult<Json<Value>> {
    auth.require("messages:send")?;
    let handle = state.instance(&auth, &id)?;
    handle
        .backend
        .set_chat_pinned(&jid, body.pinned)
        .await
        .map_err(|e| ApiError::upstream(e.to_string()))?;
    Ok(Json(json!({"ok": true, "pinned": body.pinned})))
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct MuteChat {
    /// Unix timestamp until notifications are muted (`0` unmutes, `i64::MAX` mutes indefinitely).
    pub mute_until: i64,
}

#[utoipa::path(
    patch, path = "/instances/{id}/chats/{jid}/mute", request_body = MuteChat,
    summary = "Mute or unmute a chat",
    description = "Updates notification mute settings locally and syncs remotely when supported by the platform (Telegram). **Scope:** `messages:send`.",
    params(("id" = String, Path, description = "Instance id"), ("jid" = String, Path, description = "Chat JID or Telegram peer key")),
    responses((status = 200, description = "Mute setting updated")),
    tag = "chats", security(("bearer" = ["messages:send"]), ("api_key" = []))
)]
pub async fn set_mute(
    State(state): State<AppState>,
    auth: Auth,
    Path((id, jid)): Path<(String, String)>,
    Json(body): Json<MuteChat>,
) -> ApiResult<Json<Value>> {
    auth.require("messages:send")?;
    let handle = state.instance(&auth, &id)?;
    handle
        .backend
        .set_chat_mute(&jid, body.mute_until)
        .await
        .map_err(|e| ApiError::upstream(e.to_string()))?;
    Ok(Json(json!({"ok": true, "mute_until": body.mute_until})))
}

#[derive(Deserialize, utoipa::IntoParams)]
pub struct ChatMediaQuery {
    /// Optional media kind filter (`image`, `video`, `audio`, `document`, `sticker`).
    pub kind: Option<String>,
    /// Optional text filter matched against caption/filename.
    pub q: Option<String>,
    /// Page size (default 50, max 200).
    pub limit: Option<u32>,
    /// Offset for pagination.
    pub offset: Option<u32>,
}

#[utoipa::path(
    get, path = "/instances/{id}/chats/{jid}/media", params(ChatMediaQuery),
    summary = "List media messages in a chat",
    description = "Lists media messages stored for a conversation with optional `kind` and caption/filename search filters. **Scope:** `messages:read`.",
    params(("id" = String, Path, description = "Instance id"), ("jid" = String, Path, description = "Chat JID or Telegram peer key")),
    responses((status = 200, description = "Media messages in the chat")),
    tag = "chats", security(("bearer" = ["messages:read"]), ("api_key" = []))
)]
pub async fn chat_media(
    State(state): State<AppState>,
    auth: Auth,
    Path((id, jid)): Path<(String, String)>,
    Query(q): Query<ChatMediaQuery>,
) -> ApiResult<Json<Value>> {
    auth.require("messages:read")?;
    let handle = state.instance(&auth, &id)?;
    let limit = q.limit.unwrap_or(50).min(200);
    let offset = q.offset.unwrap_or(0);
    let items = handle
        .store
        .chat_media_messages(&jid, q.kind.as_deref(), q.q.as_deref(), limit, offset)
        .map_err(store_err)?;
    Ok(Json(json!({"media": items})))
}

#[derive(Deserialize, utoipa::IntoParams)]
pub struct MediaDownloadQuery {
    /// Optional chat identifier — recommended on Telegram where numeric `msg_id` repeats across chats.
    pub chat: Option<String>,
    /// Download from upstream on demand when not yet cached locally (default `true`).
    pub download: Option<bool>,
}

#[utoipa::path(
    get, path = "/instances/{id}/messages/{msg_id}/media", params(MediaDownloadQuery),
    summary = "Download received media",
    description = "Returns the decrypted media file for a message. When not yet present locally and `download=true` (default), fetches it on demand from the source platform. **Scope:** `messages:read`.",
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
    Query(q): Query<MediaDownloadQuery>,
) -> ApiResult<impl axum::response::IntoResponse> {
    auth.require("messages:read")?;
    let handle = state.instance(&auth, &id)?;
    let msg = match q.chat.as_deref().filter(|c| !c.trim().is_empty()) {
        Some(chat) => handle
            .store
            .message_by_chat_and_id(chat, &msg_id)
            .map_err(store_err)?,
        None => handle.store.message_by_id(&msg_id).map_err(store_err)?,
    }
    .ok_or_else(|| ApiError::not_found("mensagem não encontrada"))?;
    let should_download = q.download.unwrap_or(true);
    let path_str = match msg.media_path.filter(|p| std::path::Path::new(p).exists()) {
        Some(p) => p,
        None if should_download => handle
            .backend
            .download_media(&msg.chat_jid, &msg.msg_id)
            .await
            .map_err(|e| ApiError::upstream(e.to_string()))?,
        None => return Err(ApiError::not_found("mensagem sem mídia baixada")),
    };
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

#[derive(Deserialize, utoipa::IntoParams)]
pub struct GlobalChatsQuery {
    /// Filter by platform (`whatsapp` or `telegram`).
    pub platform: Option<String>,
    /// Filter by instance ID.
    pub instance: Option<String>,
}

fn validate_platform_filter(raw: Option<String>) -> ApiResult<Option<String>> {
    match raw.map(|p| p.trim().to_ascii_lowercase()) {
        Some(p) if !matches!(p.as_str(), "whatsapp" | "telegram") => Err(ApiError::bad_request(
            "platform deve ser whatsapp ou telegram",
        )),
        other => Ok(other),
    }
}

#[utoipa::path(
    get, path = "/chats", params(GlobalChatsQuery),
    summary = "List chats across all instances",
    description = "Unified inbox: merges the conversation lists of every instance the credential can access — WhatsApp and Telegram side by side. Filter optionally by `platform` or `instance`. Each entry carries `instance`, `platform`, `mute_until` and `read_only`. **Scope:** `messages:read`.",
    responses((status = 200, description = "Chats merged across instances, pinned first then most recent")),
    tag = "chats", security(("bearer" = ["messages:read"]), ("api_key" = []))
)]
pub async fn list_all(
    State(state): State<AppState>,
    auth: Auth,
    Query(q): Query<GlobalChatsQuery>,
) -> ApiResult<Json<Value>> {
    auth.require("messages:read")?;
    let platform_filter = validate_platform_filter(q.platform)?;
    let inst_filter = q.instance.filter(|s| !s.trim().is_empty());
    let mut all: Vec<Value> = Vec::new();
    for row in visible_instances(&state, &auth)? {
        if platform_filter
            .as_deref()
            .is_some_and(|p| p != row.platform)
        {
            continue;
        }
        if inst_filter.as_deref().is_some_and(|i| i != row.id) {
            continue;
        }
        let Ok(handle) = state.manager.ensure(&row) else {
            continue; // instância com flock em outro processo não derruba a listagem
        };
        let Ok(chats) = handle.store.list_chats() else {
            continue;
        };
        for chat in &chats {
            all.push(enrich_chat(
                &handle.store,
                chat,
                Some((&row.id, &row.platform, row.label.as_deref())),
            ));
        }
    }
    all.sort_by_key(|c| {
        (
            !c.get("pinned").and_then(Value::as_bool).unwrap_or(false),
            std::cmp::Reverse(c.get("last_ts").and_then(Value::as_i64).unwrap_or(0)),
        )
    });
    Ok(Json(json!({"chats": all})))
}

#[derive(Deserialize, utoipa::IntoParams)]
pub struct GlobalSearchQuery {
    /// FTS5 query text.
    pub q: String,
    /// Filter by platform (`whatsapp` or `telegram`).
    pub platform: Option<String>,
    /// Filter by instance ID.
    pub instance: Option<String>,
    /// Max results per instance (default 20, max 100).
    pub limit: Option<u32>,
}

#[utoipa::path(
    get, path = "/messages/search", params(GlobalSearchQuery),
    summary = "Search messages across all instances",
    description = "Full-text search aggregated over every instance the credential can access. Filter optionally by `platform` or `instance`. Results carry `instance` and `platform` for routing. **Scope:** `messages:read`.",
    responses((status = 200, description = "Matching messages across instances")),
    tag = "chats", security(("bearer" = ["messages:read"]), ("api_key" = []))
)]
pub async fn search_all(
    State(state): State<AppState>,
    auth: Auth,
    Query(q): Query<GlobalSearchQuery>,
) -> ApiResult<Json<Value>> {
    auth.require("messages:read")?;
    let platform_filter = validate_platform_filter(q.platform)?;
    let inst_filter = q.instance.filter(|s| !s.trim().is_empty());
    let limit = q.limit.unwrap_or(20).min(100);
    let mut all: Vec<Value> = Vec::new();
    for row in visible_instances(&state, &auth)? {
        if platform_filter
            .as_deref()
            .is_some_and(|p| p != row.platform)
        {
            continue;
        }
        if inst_filter.as_deref().is_some_and(|i| i != row.id) {
            continue;
        }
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

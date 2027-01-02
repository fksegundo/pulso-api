//! Envio de mensagens: texto, mídia, reação, edição e revogação.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::Json;
use base64::Engine;
use rz_client::Jid;
use serde::Deserialize;
use serde_json::{json, Value};
use utoipa::ToSchema;

use crate::auth::Auth;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

fn parse_jid(s: &str) -> ApiResult<Jid> {
    s.trim()
        .parse()
        .map_err(|_| ApiError::bad_request(format!("jid inválido: {s}")))
}

fn upstream(e: rz_hub::HubError) -> ApiError {
    match e {
        rz_hub::HubError::Disconnected => ApiError::conflict("instância não está conectada"),
        rz_hub::HubError::WhatsApp(rz_client::ClientError::NotConnected)
        | rz_hub::HubError::WhatsApp(rz_client::ClientError::SocketClosed) => {
            ApiError::conflict("instância não está conectada")
        }
        rz_hub::HubError::WhatsApp(rz_client::ClientError::NotPaired) => {
            ApiError::conflict("instância não está pareada")
        }
        other => ApiError::upstream(other.to_string()),
    }
}

/// Apenas whatsapp — erro 422 claro para instâncias telegram.
fn wa_only(handle: &crate::instance::InstanceHandle, op: &str) -> ApiResult<rz_client::Client> {
    handle
        .backend
        .as_whatsapp()
        .cloned()
        .ok_or_else(|| ApiError::unprocessable(format!("{op} não existe no telegram")))
}

/// Resolve identificadores amigáveis (telefone pelado, `@username`, `tg:...`, JID)
/// para o formato canônico da plataforma.
async fn resolve_target(handle: &crate::instance::InstanceHandle, raw: &str) -> String {
    handle
        .backend
        .resolve_chat(raw)
        .await
        .unwrap_or_else(|_| raw.trim().to_string())
}

/// Bloqueia envio para conversas/canais marcados como somente leitura (`@newsletter`).
fn ensure_writable(handle: &crate::instance::InstanceHandle, chat: &str) -> ApiResult<()> {
    if handle.store.chat_is_read_only(chat) {
        return Err(ApiError::unprocessable("conversa ou canal somente leitura"));
    }
    Ok(())
}

#[derive(Deserialize, ToSchema)]
pub struct SendText {
    /// Bare digits (`5511999999999`), full JID (`...@s.whatsapp.net`) or group (`...@g.us`).
    #[schema(example = "5511999999999")]
    pub to: String,
    /// UTF-8 text body.
    #[schema(example = "Hello from pulso-api")]
    pub text: String,
    /// Stanza id of the message being replied to (quoted reply).
    pub reply_to: Option<String>,
}

#[utoipa::path(
    post, path = "/instances/{id}/messages/text", request_body = SendText,
    summary = "Send text message",
    description = "Sends a text message (optionally as a quoted reply) and returns the assigned stanza id.\n\
\n\
Delivery is end-to-end encrypted per device. A 200 means the server accepted the stanza — actual delivery is tracked by `receipt` events over SSE/webhook.\n\
\n\
**Scope:** `messages:send`. Fails with 409 when the instance is not connected/paired.",
    params(("id" = String, Path, description = "Instance id")),
    responses(
        (status = 200, description = "Message sent; returns the stanza id"),
        (status = 400, description = "Invalid JID"),
        (status = 409, description = "Instance not connected/paired"),
        (status = 502, description = "WhatsApp upstream error"),
    ),
    tag = "messages", security(("bearer" = ["messages:send"]), ("api_key" = []))
)]
pub async fn send_text(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
    Json(body): Json<SendText>,
) -> ApiResult<Json<Value>> {
    auth.require("messages:send")?;
    let handle = state.instance(&auth, &id)?;
    let to = resolve_target(&handle, &body.to).await;
    ensure_writable(&handle, &to)?;
    let result = match &body.reply_to {
        Some(quoted) => handle.backend.send_reply(&to, &body.text, quoted).await,
        None => handle.backend.send_text(&to, &body.text).await,
    };
    let msg_id = result.map_err(upstream)?;
    Ok(Json(json!({"id": msg_id})))
}

#[derive(Deserialize, ToSchema)]
pub struct SendMedia {
    /// Same JID rules as text messages.
    #[schema(example = "5511999999999")]
    pub to: String,
    /// `image` | `video` | `audio` | `ptt` (voice note) | `document` | `sticker` (webp).
    #[schema(example = "image")]
    pub kind: String,
    /// Media bytes in base64 (alternative to `url`). Max 64 MB after decoding.
    pub base64: Option<String>,
    /// http(s) URL the server downloads the media from (alternative to `base64`).
    #[schema(example = "https://me.example/banner.jpg")]
    pub url: Option<String>,
    /// Inferred from `filename` extension when absent.
    #[schema(example = "image/jpeg")]
    pub mimetype: Option<String>,
    /// Caption shown below the media (not used by `sticker`/`ptt`).
    pub caption: Option<String>,
    /// File name for `document` kind; also feeds mimetype inference.
    #[schema(example = "banner.jpg")]
    pub filename: Option<String>,
}

const MAX_MEDIA_BYTES: usize = 64 * 1024 * 1024;

async fn resolve_media(
    http: &reqwest::Client,
    body: &SendMedia,
    allow_private_urls: bool,
) -> ApiResult<(Vec<u8>, String)> {
    use futures_util::StreamExt;
    let data = if let Some(b64) = &body.base64 {
        let trimmed = b64.trim();
        // ~4/3 do limite em base64 — rejeita antes de alocar buffer gigante
        if trimmed.len() > (MAX_MEDIA_BYTES / 3 + 1) * 4 + 4 {
            return Err(ApiError::bad_request("mídia acima de 64MB"));
        }
        base64::engine::general_purpose::STANDARD
            .decode(trimmed)
            .map_err(|_| ApiError::bad_request("base64 inválido"))?
    } else if let Some(url) = &body.url {
        crate::webhook::validate_outbound_url(url, allow_private_urls).await?;
        let resp = http.get(url).send().await.map_err(|e| {
            tracing::warn!("baixar mídia {url}: {e}");
            ApiError::bad_request("não foi possível baixar mídia da URL informada")
        })?;
        if !resp.status().is_success() {
            return Err(ApiError::bad_request(format!(
                "url respondeu {}",
                resp.status()
            )));
        }
        if let Some(len) = resp.content_length() {
            if len > MAX_MEDIA_BYTES as u64 {
                return Err(ApiError::bad_request("mídia acima de 64MB"));
            }
        }
        let mut out = Vec::new();
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| {
                tracing::warn!("ler stream de mídia: {e}");
                ApiError::bad_request("falha ao ler corpo da mídia")
            })?;
            if out.len().saturating_add(chunk.len()) > MAX_MEDIA_BYTES {
                return Err(ApiError::bad_request("mídia acima de 64MB"));
            }
            out.extend_from_slice(&chunk);
        }
        out
    } else {
        return Err(ApiError::bad_request("informe `base64` ou `url`"));
    };
    if data.is_empty() {
        return Err(ApiError::bad_request("mídia vazia"));
    }
    if data.len() > MAX_MEDIA_BYTES {
        return Err(ApiError::bad_request("mídia acima de 64MB"));
    }
    let mime = body.mimetype.clone().unwrap_or_else(|| {
        body.filename
            .as_deref()
            .and_then(|f| mime_guess::from_path(f).first_raw())
            .unwrap_or("application/octet-stream")
            .to_string()
    });
    Ok((data, mime))
}

#[utoipa::path(
    post, path = "/instances/{id}/messages/media", request_body = SendMedia,
    summary = "Send media message",
    description = "Sends image, video, audio, voice note (`ptt`), document or sticker. Provide the content either inline as `base64` or as an http(s) `url` the server downloads.\n\
\n\
Notes by kind: `image`/`video` get inline previews; `ptt` renders as a playable voice note; `sticker` expects webp; `document` uses `filename` for the attachment name.\n\
\n\
**Scope:** `messages:send`.",
    params(("id" = String, Path, description = "Instance id")),
    responses(
        (status = 200, description = "Media sent; returns the stanza id"),
        (status = 400, description = "Invalid kind/base64/url, or media over 64 MB"),
        (status = 409, description = "Instance not connected/paired"),
    ),
    tag = "messages", security(("bearer" = ["messages:send"]), ("api_key" = []))
)]
pub async fn send_media(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
    Json(body): Json<SendMedia>,
) -> ApiResult<Json<Value>> {
    auth.require("messages:send")?;
    let handle = state.instance(&auth, &id)?;
    let to = resolve_target(&handle, &body.to).await;
    ensure_writable(&handle, &to)?;
    let (data, mime) =
        resolve_media(&state.manager.http, &body, state.config.allow_private_urls).await?;
    use rz_hub::MediaKind as K;
    let kind = match body.kind.as_str() {
        "image" => K::Image,
        "video" => K::Video,
        "audio" => K::Audio,
        "ptt" => K::Voice,
        "sticker" => K::Sticker,
        "document" => K::Document,
        other => {
            return Err(ApiError::bad_request(format!(
                "kind inválido: {other} (image|video|audio|ptt|document|sticker)"
            )))
        }
    };
    let filename = body.filename.as_deref().unwrap_or("arquivo");
    let result = handle
        .backend
        .send_media(
            &to,
            kind,
            &data,
            body.caption.as_deref().unwrap_or(""),
            &mime,
            filename,
        )
        .await;
    let msg_id = result.map_err(upstream)?;
    Ok(Json(json!({"id": msg_id})))
}

#[derive(Deserialize, ToSchema)]
pub struct React {
    /// Chat where the target message lives.
    #[schema(example = "5511999999999")]
    pub to: String,
    /// Stanza id of the message to react to.
    pub msg_id: String,
    /// Single emoji. Empty string removes the reaction.
    #[schema(example = "\u{1f44d}")]
    pub emoji: String,
    /// In groups: author of the original message (defaults to the chat itself for DMs).
    pub target_sender: Option<String>,
    /// Whether the target message was sent by this instance (default true).
    pub from_me: Option<bool>,
}

#[utoipa::path(
    post, path = "/instances/{id}/messages/react", request_body = React,
    summary = "React to a message",
    description = "Adds or removes (empty `emoji`) a reaction. In groups pass `target_sender` with the original author so devices can key the reaction correctly. **Scope:** `messages:send`.",
    params(("id" = String, Path, description = "Instance id")),
    responses((status = 200, description = "Reaction sent"), (status = 409, description = "Instance not connected/paired")),
    tag = "messages", security(("bearer" = ["messages:send"]), ("api_key" = []))
)]
pub async fn react(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
    Json(body): Json<React>,
) -> ApiResult<Json<Value>> {
    auth.require("messages:send")?;
    let handle = state.instance(&auth, &id)?;
    let to = resolve_target(&handle, &body.to).await;
    let _ = (&body.target_sender, body.from_me); // o backend resolve o remetente pelo store
    handle
        .backend
        .send_reaction(&to, &body.msg_id, &body.emoji)
        .await
        .map_err(upstream)?;
    Ok(Json(json!({"ok": true})))
}

#[derive(Deserialize, ToSchema)]
pub struct Edit {
    #[schema(example = "5511999999999")]
    pub to: String,
    /// Stanza id of **your own** message to edit.
    pub msg_id: String,
    /// Replacement text.
    pub text: String,
}

#[utoipa::path(
    post, path = "/instances/{id}/messages/edit", request_body = Edit,
    summary = "Edit a message",
    description = "Edits one of the instance's own messages. WhatsApp only allows editing your own messages within a limited time window (~15 minutes). **Scope:** `messages:send`.",
    params(("id" = String, Path, description = "Instance id")),
    responses((status = 200, description = "Edit sent"), (status = 409, description = "Instance not connected/paired")),
    tag = "messages", security(("bearer" = ["messages:send"]), ("api_key" = []))
)]
pub async fn edit(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
    Json(body): Json<Edit>,
) -> ApiResult<Json<Value>> {
    auth.require("messages:send")?;
    let handle = state.instance(&auth, &id)?;
    let to = resolve_target(&handle, &body.to).await;
    handle
        .backend
        .edit_message(&to, &body.msg_id, &body.text)
        .await
        .map_err(upstream)?;
    let msg_id = body.msg_id.clone();
    Ok(Json(json!({"id": msg_id})))
}

#[derive(Deserialize, ToSchema)]
pub struct Revoke {
    #[schema(example = "5511999999999")]
    pub to: String,
    /// Stanza id of the message to delete for everyone.
    pub msg_id: String,
    /// Must be true — only own messages can be revoked (kept for forward compatibility).
    #[serde(default = "default_from_me")]
    #[schema(example = true)]
    pub from_me: bool,
}

fn default_from_me() -> bool {
    true
}

#[utoipa::path(
    post, path = "/instances/{id}/messages/revoke", request_body = Revoke,
    summary = "Revoke a message (delete for everyone)",
    description = "Deletes a message for everyone in the chat (\"apagar para todos\"). Only works for messages sent by this instance within WhatsApp's time window. **Scope:** `messages:send`.",
    params(("id" = String, Path, description = "Instance id")),
    responses((status = 200, description = "Revocation sent"), (status = 409, description = "Instance not connected/paired")),
    tag = "messages", security(("bearer" = ["messages:send"]), ("api_key" = []))
)]
pub async fn revoke(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
    Json(body): Json<Revoke>,
) -> ApiResult<Json<Value>> {
    auth.require("messages:send")?;
    let handle = state.instance(&auth, &id)?;
    let to = resolve_target(&handle, &body.to).await;
    handle
        .backend
        .delete_messages(&to, std::slice::from_ref(&body.msg_id), true)
        .await
        .map_err(upstream)?;
    let msg_id = body.msg_id.clone();
    Ok(Json(json!({"id": msg_id})))
}

#[derive(Deserialize, ToSchema)]
pub struct SendContact {
    #[schema(example = "5511999999999")]
    pub to: String,
    #[schema(example = "Ada Lovelace")]
    pub display_name: String,
    #[schema(example = "+5511988887777")]
    pub phone: String,
}

#[utoipa::path(
    post, path = "/instances/{id}/messages/contact", request_body = SendContact,
    summary = "Send a contact card (vCard)",
    description = "Shares a vCard 3.0 contact card in a chat. **Scope:** `messages:send`.",
    params(("id" = String, Path, description = "Instance id")),
    responses((status = 200, description = "Contact sent")),
    tag = "messages", security(("bearer" = ["messages:send"]), ("api_key" = []))
)]
pub async fn send_contact(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
    Json(body): Json<SendContact>,
) -> ApiResult<Json<Value>> {
    auth.require("messages:send")?;
    let handle = state.instance(&auth, &id)?;
    let client = wa_only(&handle, "cartão de contato")?;
    let to = resolve_target(&handle, &body.to).await;
    ensure_writable(&handle, &to)?;
    let jid = parse_jid(&to)?;
    let msg_id = rz_client::send_contact(&client, &jid, &body.display_name, &body.phone)
        .await
        .map_err(|e| upstream(rz_hub::HubError::WhatsApp(e)))?;
    Ok(Json(json!({"id": msg_id})))
}

#[derive(Deserialize, ToSchema)]
pub struct SendGif {
    #[schema(example = "5511999999999")]
    pub to: String,
    /// MP4 video bytes as base64 (or provide `url`).
    pub base64: Option<String>,
    /// Public HTTP(S) URL of an MP4 GIF loop.
    pub url: Option<String>,
    pub caption: Option<String>,
}

#[utoipa::path(
    post, path = "/instances/{id}/messages/gif", request_body = SendGif,
    summary = "Send a GIF animation",
    description = "Sends an animated MP4 loop rendered inline as a WhatsApp GIF. **Scope:** `messages:send`.",
    params(("id" = String, Path, description = "Instance id")),
    responses((status = 200, description = "GIF sent")),
    tag = "messages", security(("bearer" = ["messages:send"]), ("api_key" = []))
)]
pub async fn send_gif(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
    Json(body): Json<SendGif>,
) -> ApiResult<Json<Value>> {
    auth.require("messages:send")?;
    let handle = state.instance(&auth, &id)?;
    let to = resolve_target(&handle, &body.to).await;
    ensure_writable(&handle, &to)?;
    let media_req = SendMedia {
        to: to.clone(),
        kind: "video".into(),
        base64: body.base64,
        url: body.url,
        mimetype: Some("video/mp4".into()),
        caption: body.caption.clone(),
        filename: None,
    };
    let (data, _) = resolve_media(
        &state.manager.http,
        &media_req,
        state.config.allow_private_urls,
    )
    .await?;
    let msg_id = handle
        .backend
        .send_media(
            &to,
            rz_hub::MediaKind::Gif,
            &data,
            body.caption.as_deref().unwrap_or(""),
            "video/mp4",
            "gif.mp4",
        )
        .await
        .map_err(upstream)?;
    Ok(Json(json!({"id": msg_id})))
}

#[derive(Deserialize, ToSchema)]
pub struct TextStatus {
    #[schema(example = "Online via pulso-api!")]
    pub text: String,
}

#[utoipa::path(
    post, path = "/instances/{id}/status/text", request_body = TextStatus,
    summary = "Post a text Status (Story)",
    description = "Publishes a text Status to `status@broadcast`. **Scope:** `messages:send`.",
    params(("id" = String, Path, description = "Instance id")),
    responses((status = 200, description = "Status published")),
    tag = "messages", security(("bearer" = ["messages:send"]), ("api_key" = []))
)]
pub async fn post_text_status(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
    Json(body): Json<TextStatus>,
) -> ApiResult<Json<Value>> {
    auth.require("messages:send")?;
    let handle = state.instance(&auth, &id)?;
    let client = wa_only(&handle, "status/stories")?;
    let msg_id = rz_client::post_text_status(&client, &body.text)
        .await
        .map_err(|e| upstream(rz_hub::HubError::WhatsApp(e)))?;
    Ok(Json(json!({"id": msg_id})))
}

#[derive(Deserialize, ToSchema)]
pub struct ImageStatus {
    pub base64: Option<String>,
    pub url: Option<String>,
    pub mimetype: Option<String>,
    pub caption: Option<String>,
}

#[utoipa::path(
    post, path = "/instances/{id}/status/image", request_body = ImageStatus,
    summary = "Post an image Status (Story)",
    description = "Publishes an image Status to `status@broadcast`. **Scope:** `messages:send`.",
    params(("id" = String, Path, description = "Instance id")),
    responses((status = 200, description = "Image status published")),
    tag = "messages", security(("bearer" = ["messages:send"]), ("api_key" = []))
)]
pub async fn post_image_status(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
    Json(body): Json<ImageStatus>,
) -> ApiResult<Json<Value>> {
    auth.require("messages:send")?;
    let handle = state.instance(&auth, &id)?;
    let media_req = SendMedia {
        to: "status@broadcast".into(),
        kind: "image".into(),
        base64: body.base64,
        url: body.url,
        mimetype: body.mimetype,
        caption: body.caption.clone(),
        filename: None,
    };
    let (data, mime) = resolve_media(
        &state.manager.http,
        &media_req,
        state.config.allow_private_urls,
    )
    .await?;
    let client = wa_only(&handle, "status/stories")?;
    let msg_id = rz_client::post_image_status(&client, &data, &mime, body.caption.as_deref(), "")
        .await
        .map_err(|e| upstream(rz_hub::HubError::WhatsApp(e)))?;
    Ok(Json(json!({"id": msg_id})))
}

// ----------------------------------------------------------------------
// Encaminhamento cross-instance — inclusive WhatsApp ↔ Telegram.
// ----------------------------------------------------------------------

#[derive(Deserialize, ToSchema)]
pub struct ForwardMessages {
    /// Ids das mensagens na instância de origem (path `{id}`).
    #[schema(example = json!(["3EB0A1B2C3D4E5F6"]))]
    pub msg_ids: Vec<String>,
    /// Chat de origem opcional — recomendado no Telegram onde `msg_id` numérico se repete entre chats.
    #[serde(default)]
    pub from_chat: Option<String>,
    /// Instância de destino — omitida = mesma instância da origem.
    #[schema(example = "telegram-bot")]
    pub to_instance: Option<String>,
    /// Chat de destino no formato da plataforma dele
    /// (jid whatsapp `5511...@s.whatsapp.net` ou peer telegram `tg:user:123`).
    #[schema(example = "5511999999999@s.whatsapp.net")]
    pub to_chat: String,
}

#[utoipa::path(
    post, path = "/instances/{id}/messages/forward", request_body = ForwardMessages,
    summary = "Forward messages across instances",
    description = "Re-sends messages from this instance into any chat of any instance — including across platforms (WhatsApp ↔ Telegram). Media is downloaded on-demand from the source account and re-uploaded by the destination account; there is no native cross-platform forward. Each message reports its own outcome — individual failures don't abort the batch.\n\
\n\
**Scopes:** `messages:read` **and** `messages:send`, with instance access to both source and destination.",
    params(("id" = String, Path, description = "Source instance id")),
    responses(
        (status = 200, description = "Per-message forward outcomes"),
        (status = 403, description = "Missing scope or instance access"),
    ),
    tag = "messages", security(("bearer" = ["messages:read", "messages:send"]), ("api_key" = []))
)]
pub async fn forward(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
    Json(body): Json<ForwardMessages>,
) -> ApiResult<Json<Value>> {
    // a credencial precisa ler na origem E enviar no destino — os dois
    // escopos são exigidos independentemente de ser a mesma instância
    auth.require("messages:read")?;
    auth.require("messages:send")?;
    if body.msg_ids.is_empty() {
        return Err(ApiError::bad_request("informe ao menos uma mensagem"));
    }
    if body.msg_ids.len() > 50 {
        return Err(ApiError::bad_request("máximo de 50 mensagens por forward"));
    }
    let source = state.instance(&auth, &id)?;
    let dest = match &body.to_instance {
        Some(dest_id) if dest_id != &id => state.instance(&auth, dest_id)?,
        _ => Arc::clone(&source),
    };
    // resolve o chat no formato da plataforma de destino (aceita @user do tg)
    let to_chat = dest
        .backend
        .resolve_chat(&body.to_chat)
        .await
        .map_err(|e| ApiError::bad_request(format!("chat de destino inválido: {e}")))?;
    ensure_writable(&dest, &to_chat)?;
    let from_chat = match &body.from_chat {
        Some(raw) if !raw.trim().is_empty() => Some(resolve_target(&source, raw).await),
        _ => None,
    };
    let mut outcomes = Vec::new();
    for msg_id in &body.msg_ids {
        let result = rz_hub::forward_between_in_chat(
            &source.backend,
            &dest.backend,
            from_chat.as_deref(),
            msg_id,
            &to_chat,
        )
        .await;
        outcomes.push(match result {
            Ok(dest_id) => json!({
                "source_msg_id": msg_id,
                "dest_msg_id": dest_id,
                "ok": true,
            }),
            Err(e) => json!({
                "source_msg_id": msg_id,
                "ok": false,
                "error": e.to_string(),
            }),
        });
    }
    Ok(Json(json!({
        "from_instance": id,
        "to_instance": body.to_instance.as_deref().unwrap_or(&id),
        "to_chat": to_chat,
        "results": outcomes,
    })))
}

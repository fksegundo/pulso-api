//! Envio de mensagens: texto, mídia, reação, edição e revogação.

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

fn upstream(e: rz_client::ClientError) -> ApiError {
    match e {
        rz_client::ClientError::NotConnected | rz_client::ClientError::SocketClosed => {
            ApiError::conflict("instância não está conectada")
        }
        rz_client::ClientError::NotPaired => ApiError::conflict("instância não está pareada"),
        other => ApiError::upstream(other.to_string()),
    }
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
    let jid = parse_jid(&body.to)?;
    let result = match &body.reply_to {
        Some(quoted) => {
            let qsender = handle
                .store
                .message_by_id(quoted)
                .ok()
                .flatten()
                .map_or_else(|| body.to.clone(), |m| m.sender);
            rz_client::send_text_reply(&handle.client, &jid, &body.text, quoted, &qsender).await
        }
        None => rz_client::send_text(&handle.client, &jid, &body.text).await,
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
    let jid = parse_jid(&body.to)?;
    let (data, mime) =
        resolve_media(&state.manager.http, &body, state.config.allow_private_urls).await?;
    let cap = body.caption.as_deref();
    let client = &handle.client;
    let result = match body.kind.as_str() {
        "image" => rz_client::send_image(client, &jid, &data, &mime, cap).await,
        "video" => rz_client::send_video(client, &jid, &data, &mime, cap).await,
        "audio" => rz_client::send_audio(client, &jid, &data, &mime, false).await,
        "ptt" => rz_client::send_audio(client, &jid, &data, &mime, true).await,
        "sticker" => rz_client::send_sticker(client, &jid, &data).await,
        "document" => {
            let name = body.filename.as_deref().unwrap_or("arquivo");
            rz_client::send_document(client, &jid, &data, &mime, name, cap).await
        }
        other => {
            return Err(ApiError::bad_request(format!(
                "kind inválido: {other} (image|video|audio|ptt|document|sticker)"
            )))
        }
    };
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
    let jid = parse_jid(&body.to)?;
    let sender = match &body.target_sender {
        Some(s) => parse_jid(s)?,
        None => jid.clone(),
    };
    let msg_id = rz_client::send_reaction(
        &handle.client,
        &jid,
        &body.msg_id,
        &sender,
        &body.emoji,
        body.from_me.unwrap_or(true),
    )
    .await
    .map_err(upstream)?;
    Ok(Json(json!({"id": msg_id})))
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
    let jid = parse_jid(&body.to)?;
    let msg_id = rz_client::send_edit(&handle.client, &jid, &body.msg_id, &body.text)
        .await
        .map_err(upstream)?;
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
    let jid = parse_jid(&body.to)?;
    let msg_id = rz_client::send_revoke(&handle.client, &jid, &body.msg_id, body.from_me)
        .await
        .map_err(upstream)?;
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
    let jid = parse_jid(&body.to)?;
    let msg_id = rz_client::send_contact(&handle.client, &jid, &body.display_name, &body.phone)
        .await
        .map_err(upstream)?;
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
    let jid = parse_jid(&body.to)?;
    let media_req = SendMedia {
        to: body.to,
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
    let msg_id = rz_client::send_gif(&handle.client, &jid, &data, body.caption.as_deref())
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
    let msg_id = rz_client::post_text_status(&handle.client, &body.text)
        .await
        .map_err(upstream)?;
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
    let msg_id =
        rz_client::post_image_status(&handle.client, &data, &mime, body.caption.as_deref(), "")
            .await
            .map_err(upstream)?;
    Ok(Json(json!({"id": msg_id})))
}

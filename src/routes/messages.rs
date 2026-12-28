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
    /// número (`5511...`), `jid@s.whatsapp.net` ou `...@g.us`
    pub to: String,
    pub text: String,
    /// stanza id da mensagem respondida
    pub reply_to: Option<String>,
}

#[utoipa::path(
    post, path = "/instances/{id}/messages/text", request_body = SendText,
    responses((status = 200, description = "Mensagem enviada; devolve o stanza id")),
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
    pub to: String,
    /// `image` | `video` | `audio` | `ptt` | `document` | `sticker`
    pub kind: String,
    /// conteúdo em base64 (alternativa a `url`)
    pub base64: Option<String>,
    /// URL http(s) para baixar a mídia (alternativa a `base64`)
    pub url: Option<String>,
    /// inferido de `filename`/extensão quando ausente
    pub mimetype: Option<String>,
    pub caption: Option<String>,
    pub filename: Option<String>,
}

const MAX_MEDIA_BYTES: usize = 64 * 1024 * 1024;

async fn resolve_media(http: &reqwest::Client, body: &SendMedia) -> ApiResult<(Vec<u8>, String)> {
    let data = if let Some(b64) = &body.base64 {
        base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|_| ApiError::bad_request("base64 inválido"))?
    } else if let Some(url) = &body.url {
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return Err(ApiError::bad_request("url deve ser http(s)"));
        }
        let resp = http
            .get(url)
            .send()
            .await
            .map_err(|e| ApiError::bad_request(format!("baixar mídia: {e}")))?;
        if !resp.status().is_success() {
            return Err(ApiError::bad_request(format!(
                "url respondeu {}",
                resp.status()
            )));
        }
        resp.bytes()
            .await
            .map_err(|e| ApiError::bad_request(format!("ler mídia: {e}")))?
            .to_vec()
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
    responses((status = 200, description = "Mídia enviada")),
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
    let (data, mime) = resolve_media(&state.manager.http, &body).await?;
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
    pub to: String,
    pub msg_id: String,
    /// vazio remove a reação
    pub emoji: String,
    /// em grupos: autor da mensagem original (default: o próprio chat)
    pub target_sender: Option<String>,
    pub from_me: Option<bool>,
}

#[utoipa::path(
    post, path = "/instances/{id}/messages/react", request_body = React,
    responses((status = 200, description = "Reação enviada")),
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
    pub to: String,
    pub msg_id: String,
    pub text: String,
}

#[utoipa::path(
    post, path = "/instances/{id}/messages/edit", request_body = Edit,
    responses((status = 200, description = "Edição enviada")),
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
    pub to: String,
    pub msg_id: String,
    #[serde(default = "default_from_me")]
    pub from_me: bool,
}

fn default_from_me() -> bool {
    true
}

#[utoipa::path(
    post, path = "/instances/{id}/messages/revoke", request_body = Revoke,
    responses((status = 200, description = "Revogação enviada")),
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

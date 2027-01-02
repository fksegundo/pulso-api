//! Eventos em tempo real: SSE por instância + teste de webhook.

use std::convert::Infallible;

use axum::extract::{Path, Query, State};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::Json;
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::json;
use tokio_stream::wrappers::BroadcastStream;

use crate::auth::Auth;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::webhook::deliver_once;

#[derive(Deserialize, utoipa::IntoParams)]
pub struct EventsQuery {
    /// Only events whose `chat` field matches this JID.
    pub chat: Option<String>,
    /// CSV of event names (`message,receipt,...`). Empty = all events.
    pub events: Option<String>,
}

#[utoipa::path(
    get, path = "/instances/{id}/events", params(EventsQuery),
    summary = "Subscribe to live events (SSE)",
    description = "Server-Sent Events stream of everything happening in the instance: `qr`, `pair_success`, `connected`, `disconnected`, `logged_out`, `message`, `receipt`, `chatstate` etc.\n\
\n\
Each SSE event is named after the event type and the `data` is a JSON object with at least `event`, `instance`, `ts` plus type-specific fields (`chat`, sender, message payloads). `chat`/`events` query params filter server-side.\n\
\n\
```bash\n\
curl -N -H \"Authorization: Bearer $TOKEN\" \\
  \"localhost:8080/instances/store-1/events?events=message,receipt\"\n\
```\n\
\n\
**Scope:** `events:subscribe`.",
    params(("id" = String, Path, description = "Instance id")),
    responses((status = 200, description = "SSE stream of instance events", content_type = "text/event-stream")),
    tag = "events", security(("bearer" = ["events:subscribe"]), ("api_key" = []))
)]
pub async fn sse(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
    Query(q): Query<EventsQuery>,
) -> ApiResult<Sse<impl futures_util::Stream<Item = Result<SseEvent, Infallible>>>> {
    auth.require("events:subscribe")?;
    let handle = state.instance(&auth, &id)?;
    let names: Vec<String> = q
        .events
        .map(|e| e.split(',').map(|s| s.trim().to_string()).collect())
        .unwrap_or_default();
    let chat = q.chat;
    // Eventos de pareamento (QR) exigem instances:write ou admin — mesmo modelo de GET /qr
    let can_see_pairing = auth
        .grant
        .scopes
        .iter()
        .any(|s| s == "admin" || s == "instances:write");
    let stream = BroadcastStream::new(handle.sse.subscribe()).filter_map(move |item| {
        let names = names.clone();
        let chat = chat.clone();
        async move {
            let payload = match item {
                Ok(v) => v,
                Err(_) => return None, // lagged: cliente reconecta
            };
            let ev_name = payload.get("event").and_then(|e| e.as_str()).unwrap_or("");
            if !can_see_pairing
                && matches!(
                    ev_name,
                    "qr" | "pair_success" | "pair_error" | "tg_auth_state"
                )
            {
                return None;
            }
            if !names.is_empty() && !names.iter().any(|n| n == ev_name) {
                return None;
            }
            if let Some(want) = &chat {
                let ev_chat = payload.get("chat").and_then(|c| c.as_str());
                if ev_chat != Some(want.as_str()) {
                    return None;
                }
            }
            let name = payload
                .get("event")
                .and_then(|e| e.as_str())
                .unwrap_or("event")
                .to_string();
            Some(Ok(SseEvent::default()
                .event(name)
                .data(payload.to_string())))
        }
    });
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

#[derive(Deserialize, utoipa::IntoParams)]
pub struct GlobalEventsQuery {
    /// CSV of instance IDs to include. Empty = all instances allowed by the credential.
    pub instance: Option<String>,
    /// Filter by platform (`whatsapp` or `telegram`).
    pub platform: Option<String>,
    /// Only events whose `chat` field matches this identifier.
    pub chat: Option<String>,
    /// CSV of event names (`message,receipt,...`). Empty = all events.
    pub events: Option<String>,
}

#[utoipa::path(
    get, path = "/events", params(GlobalEventsQuery),
    summary = "Subscribe to live events across all instances (SSE)",
    description = "Unified multi-instance Server-Sent Events stream across WhatsApp and Telegram instances visible to the credential. Filter by `instance`, `platform`, `chat`, and/or `events`.\n\
\n\
**Scope:** `events:subscribe`. Pairing/auth events (`qr`, `pair_success`, `pair_error`, `tg_auth_state`) require `instances:write` or `admin`.",
    responses((status = 200, description = "Aggregated SSE stream", content_type = "text/event-stream")),
    tag = "events", security(("bearer" = ["events:subscribe"]), ("api_key" = []))
)]
pub async fn sse_all(
    State(state): State<AppState>,
    auth: Auth,
    Query(q): Query<GlobalEventsQuery>,
) -> ApiResult<Sse<impl futures_util::Stream<Item = Result<SseEvent, Infallible>>>> {
    auth.require("events:subscribe")?;
    let names: Vec<String> = q
        .events
        .map(|e| {
            e.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let wanted_instances: Vec<String> = q
        .instance
        .map(|e| {
            e.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let platform = q.platform.map(|p| p.trim().to_ascii_lowercase());
    if let Some(ref p) = platform {
        if !matches!(p.as_str(), "whatsapp" | "telegram") {
            return Err(ApiError::bad_request(
                "platform deve ser whatsapp ou telegram",
            ));
        }
    }
    let chat = q.chat;
    let is_admin = auth.grant.scopes.iter().any(|s| s == "admin");
    let can_see_pairing = is_admin || auth.grant.scopes.iter().any(|s| s == "instances:write");
    let allow_all_instances = is_admin || auth.grant.instances.iter().any(|i| i == "*");
    let allowed_instances = auth.grant.instances.clone();
    let stream = BroadcastStream::new(state.manager.events.subscribe()).filter_map(move |item| {
        let names = names.clone();
        let wanted_instances = wanted_instances.clone();
        let platform = platform.clone();
        let chat = chat.clone();
        let allowed_instances = allowed_instances.clone();
        async move {
            let payload = match item {
                Ok(v) => v,
                Err(_) => return None,
            };
            let ev_inst = payload
                .get("instance")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !allow_all_instances && !allowed_instances.iter().any(|i| i == ev_inst) {
                return None;
            }
            if !wanted_instances.is_empty() && !wanted_instances.iter().any(|i| i == ev_inst) {
                return None;
            }
            if let Some(ref want_p) = platform {
                let ev_p = payload
                    .get("platform")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if ev_p != want_p {
                    return None;
                }
            }
            let ev_name = payload.get("event").and_then(|e| e.as_str()).unwrap_or("");
            if !can_see_pairing
                && matches!(
                    ev_name,
                    "qr" | "pair_success" | "pair_error" | "tg_auth_state"
                )
            {
                return None;
            }
            if !names.is_empty() && !names.iter().any(|n| n == ev_name) {
                return None;
            }
            if let Some(want) = &chat {
                let ev_chat = payload.get("chat").and_then(|c| c.as_str());
                if ev_chat != Some(want.as_str()) {
                    return None;
                }
            }
            let name = payload
                .get("event")
                .and_then(|e| e.as_str())
                .unwrap_or("event")
                .to_string();
            Some(Ok(SseEvent::default()
                .event(name)
                .data(payload.to_string())))
        }
    });
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

#[utoipa::path(
    post, path = "/instances/{id}/webhook/test",
    summary = "Send a test webhook delivery",
    description = "Delivers a synthetic `test` event to the configured webhook **once** (no retry) and reports the outcome — handy for validating URL, firewall and signature verification. Signed exactly like real deliveries when `webhook_secret` is set. **Scope:** `events:subscribe`.",
    params(("id" = String, Path, description = "Instance id")),
    responses(
        (status = 200, description = "Test delivery result"),
        (status = 409, description = "Instance has no webhook_url configured"),
    ),
    tag = "events", security(("bearer" = ["events:subscribe"]), ("api_key" = []))
)]
pub async fn webhook_test(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    auth.require("events:subscribe")?;
    let handle = state.instance(&auth, &id)?;
    let (url, secret) = {
        let cfg = handle.webhook.read().unwrap_or_else(|e| e.into_inner());
        (cfg.url.clone(), cfg.secret.clone())
    };
    let Some(url) = url else {
        return Err(ApiError::conflict("instância sem webhook_url configurado"));
    };
    crate::webhook::validate_outbound_url(&url, state.config.allow_private_urls).await?;
    let payload = json!({
        "event": "test", "instance": id, "ts": crate::db::now(),
    });
    match deliver_once(&state.manager.http, &url, secret.as_deref(), &payload).await {
        Ok(status) => Ok(Json(json!({
            "delivered": status.is_success(), "status": status.as_u16(),
        }))),
        Err(e) => {
            tracing::warn!("webhook test {id} falhou: {e}");
            let reason = if e.is_timeout() {
                "timeout na entrega do webhook"
            } else if e.is_connect() {
                "falha de conexão com o destino do webhook"
            } else {
                "erro de transporte na entrega do webhook"
            };
            Ok(Json(json!({"delivered": false, "error": reason})))
        }
    }
}

#[derive(Deserialize, utoipa::IntoParams)]
pub struct DeliveriesQuery {
    /// Only return failed deliveries (DLQ).
    pub failed: Option<bool>,
    /// Maximum entries (default 50, max 200).
    pub limit: Option<u32>,
}

#[utoipa::path(
    get, path = "/instances/{id}/webhook/deliveries", params(DeliveriesQuery),
    summary = "List webhook deliveries (history / DLQ)",
    description = "Returns persisted webhook delivery attempts for an instance, newest first. Pass `failed=true` to inspect the dead-letter queue. **Scope:** `events:subscribe`.",
    params(("id" = String, Path, description = "Instance id")),
    responses((status = 200, description = "Webhook delivery records")),
    tag = "events", security(("bearer" = ["events:subscribe"]), ("api_key" = []))
)]
pub async fn webhook_deliveries(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
    Query(q): Query<DeliveriesQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    auth.require("events:subscribe")?;
    let _ = state.instance(&auth, &id)?;
    let limit = q.limit.unwrap_or(50).min(200);
    let items = state
        .db
        .list_webhook_deliveries(&id, q.failed.unwrap_or(false), limit)?;
    Ok(Json(json!({"deliveries": items})))
}

#[utoipa::path(
    post, path = "/instances/{id}/webhook/deliveries/{delivery_id}/retry",
    summary = "Retry a failed webhook delivery",
    description = "Replays a stored webhook delivery payload once against the currently configured webhook URL (or the original URL if unchanged) and updates its delivery status. **Scope:** `events:subscribe`.",
    params(
        ("id" = String, Path, description = "Instance id"),
        ("delivery_id" = i64, Path, description = "Delivery record id"),
    ),
    responses(
        (status = 200, description = "Replay result"),
        (status = 404, description = "Delivery record not found"),
    ),
    tag = "events", security(("bearer" = ["events:subscribe"]), ("api_key" = []))
)]
pub async fn webhook_retry(
    State(state): State<AppState>,
    auth: Auth,
    Path((id, delivery_id)): Path<(String, i64)>,
) -> ApiResult<Json<serde_json::Value>> {
    auth.require("events:subscribe")?;
    let handle = state.instance(&auth, &id)?;
    let (orig_url, payload_str) = state
        .db
        .get_webhook_delivery(&id, delivery_id)?
        .ok_or_else(|| ApiError::not_found("entrega de webhook não encontrada"))?;
    let (cfg_url, secret) = {
        let cfg = handle.webhook.read().unwrap_or_else(|e| e.into_inner());
        (cfg.url.clone(), cfg.secret.clone())
    };
    let url = cfg_url.unwrap_or(orig_url);
    crate::webhook::validate_outbound_url(&url, state.config.allow_private_urls).await?;
    let payload: serde_json::Value = serde_json::from_str(&payload_str)
        .map_err(|_| ApiError::internal("payload armazenado inválido"))?;
    match deliver_once(&state.manager.http, &url, secret.as_deref(), &payload).await {
        Ok(status) => {
            let ok = status.is_success();
            let err = if ok {
                None
            } else {
                Some(format!("HTTP {}", status.as_u16()))
            };
            state.db.update_webhook_delivery_retry(
                delivery_id,
                Some(status.as_u16()),
                ok,
                err.as_deref(),
            );
            Ok(Json(json!({"delivered": ok, "status": status.as_u16()})))
        }
        Err(e) => {
            tracing::warn!("webhook retry {id}#{delivery_id} falhou: {e}");
            state.db.update_webhook_delivery_retry(
                delivery_id,
                None,
                false,
                Some("erro de transporte"),
            );
            Ok(Json(
                json!({"delivered": false, "error": "erro de transporte na entrega do webhook"}),
            ))
        }
    }
}

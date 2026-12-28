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
    let stream = BroadcastStream::new(handle.sse.subscribe()).filter_map(move |item| {
        let names = names.clone();
        let chat = chat.clone();
        async move {
            let payload = match item {
                Ok(v) => v,
                Err(_) => return None, // lagged: cliente reconecta
            };
            if !names.is_empty()
                && !payload
                    .get("event")
                    .and_then(|e| e.as_str())
                    .is_some_and(|e| names.iter().any(|n| n == e))
            {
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
    let payload = json!({
        "event": "test", "instance": id, "ts": crate::db::now(),
    });
    match deliver_once(&state.manager.http, &url, secret.as_deref(), &payload).await {
        Ok(status) => Ok(Json(json!({
            "delivered": status.is_success(), "status": status.as_u16(),
        }))),
        Err(e) => Ok(Json(json!({"delivered": false, "error": e.to_string()}))),
    }
}

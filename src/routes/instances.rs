//! CRUD e ciclo de vida das instâncias (contas WhatsApp).

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use utoipa::ToSchema;

use crate::auth::Auth;
use crate::db::{now, InstanceRow};
use crate::error::{ApiError, ApiResult};
use crate::instance::{InstanceHandle, InstanceState};
use crate::manager::{new_instance_id, valid_instance_id};
use crate::state::AppState;
use crate::webhook::WebhookCfg;

#[derive(Deserialize, ToSchema)]
pub struct CreateInstance {
    /// `[a-z0-9_-]{2,48}` — becomes the directory name under
    /// `$PULSO_DATA_DIR/instances/`. Omitted = generated (`i_<hex>`).
    #[schema(example = "store-1")]
    pub id: Option<String>,
    /// `whatsapp` (default) ou `telegram`.
    #[serde(default)]
    #[schema(example = "whatsapp")]
    pub platform: Option<String>,
    /// Rótulo humano da instância — exibido no painel e útil em integrações.
    #[serde(default)]
    #[schema(example = "Loja principal")]
    pub label: Option<String>,
    /// Credenciais de API do Telegram (my.telegram.org). Sem elas a instância
    /// usa `PULSO_TG_API_ID`/`PULSO_TG_API_HASH` do servidor.
    #[serde(default)]
    pub tg_api_id: Option<i32>,
    #[serde(default)]
    pub tg_api_hash: Option<String>,
    /// http(s) endpoint that receives instance events.
    #[schema(example = "https://me.example/hooks/whatsapp")]
    pub webhook_url: Option<String>,
    /// HMAC-SHA256 secret used to sign webhook deliveries. Never returned by the API.
    pub webhook_secret: Option<String>,
    /// Event names the webhook receives (empty = all). E.g. `["message", "receipt"]`.
    #[serde(default)]
    #[schema(example = json!([]))]
    pub events: Vec<String>,
    /// Connect to WhatsApp right after creation (starts pairing when unpaired).
    #[serde(default = "default_true")]
    #[schema(example = true)]
    pub auto_connect: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize, ToSchema)]
pub struct UpdateInstance {
    /// Absent = unchanged; `null` = clear the webhook.
    pub webhook_url: Option<Option<String>>,
    /// Absent = unchanged; `null` = stop signing deliveries.
    pub webhook_secret: Option<Option<String>>,
    /// Absent = unchanged. Empty array = receive all events.
    pub events: Option<Vec<String>>,
    /// Absent = unchanged.
    pub auto_connect: Option<bool>,
}

fn instance_json(row: &InstanceRow, handle: Option<&Arc<InstanceHandle>>) -> Value {
    let (state, paired, me) = match handle {
        Some(h) => {
            // identidade normalizada por plataforma: whatsapp expõe jid/lid,
            // telegram expõe user_id/username/phone da sessão persistida
            let me = match h.platform {
                rz_hub::Platform::WhatsApp => {
                    if let Some(client) = h.backend.as_whatsapp() {
                        let dev = client.device();
                        json!({"jid": dev.jid, "lid": dev.lid, "push_name": dev.push_name})
                    } else {
                        Value::Null
                    }
                }
                rz_hub::Platform::Telegram => match h.store.tg_session() {
                    Ok(Some(sess)) => json!({
                        "user_id": sess.user_id,
                        "username": sess.username,
                        "phone": sess.phone,
                        "display_name": sess.display_name,
                        "is_bot": sess.is_bot,
                    }),
                    _ => Value::Null,
                },
            };
            let paired = match h.platform {
                rz_hub::Platform::WhatsApp => {
                    h.backend.as_whatsapp().is_some_and(|c| c.is_paired())
                }
                rz_hub::Platform::Telegram => h.store.tg_session().ok().flatten().is_some(),
            };
            (h.state().as_str(), paired, me)
        }
        None => ("disconnected", false, Value::Null),
    };
    json!({
        "id": row.id,
        "platform": row.platform,
        "label": row.label,
        "state": state,
        "paired": paired,
        "me": me,
        "webhook_url": row.webhook_url,
        "events": row.events,
        "auto_connect": row.auto_connect,
        "created_at": row.created_at,
    })
}

#[utoipa::path(
    post, path = "/instances", request_body = CreateInstance,
    summary = "Create instance",
    description = "Creates an isolated WhatsApp account slot. The instance gets its own directory `$PULSO_DATA_DIR/instances/<id>/` with a `flock`-locked `session.db` — it is opened immediately, so an id collision with a running instance fails fast.\n\
\n\
With `auto_connect` (default) the client connects to WhatsApp right away; unpaired instances enter the `qr` state and the pairing code becomes available at `GET /instances/{id}/qr`.\n\
\n\
**Scope:** `instances:write`. The credential must also be allowed on the instance id (or hold `[\"*\"]`).",
    responses(
        (status = 200, description = "Instance created"),
        (status = 400, description = "Invalid id or webhook_url"),
        (status = 403, description = "Missing scope or instance not allowed"),
        (status = 409, description = "Id already exists"),
    ),
    tag = "instances", security(("bearer" = []), ("api_key" = []))
)]
pub async fn create(
    State(state): State<AppState>,
    auth: Auth,
    Json(body): Json<CreateInstance>,
) -> ApiResult<Json<Value>> {
    auth.require("instances:write")?;
    let id = match body.id {
        Some(id) => {
            if !valid_instance_id(&id) {
                return Err(ApiError::bad_request("id inválido: use [a-z0-9_-]{2,48}"));
            }
            id
        }
        None => new_instance_id()?,
    };
    auth.require_instance(&id)?;
    if let Some(u) = &body.webhook_url {
        crate::webhook::validate_url_syntax(u, state.config.allow_private_urls)?;
    }
    let platform = body
        .platform
        .as_deref()
        .unwrap_or("whatsapp")
        .to_lowercase();
    if !matches!(platform.as_str(), "whatsapp" | "telegram") {
        return Err(ApiError::bad_request(
            "platform deve ser whatsapp ou telegram",
        ));
    }
    if platform == "telegram" {
        let tem_proprias = body.tg_api_id.is_some() && body.tg_api_hash.is_some();
        let tem_servidor = state.config.tg_api_id.is_some() && state.config.tg_api_hash.is_some();
        if !tem_proprias && !tem_servidor {
            return Err(ApiError::bad_request(
                "instância telegram exige tg_api_id/tg_api_hash na criação ou PULSO_TG_API_ID/PULSO_TG_API_HASH no servidor",
            ));
        }
    }
    let row = InstanceRow {
        id: id.clone(),
        platform,
        label: body.label,
        tg_api_id: body.tg_api_id,
        tg_api_hash: body.tg_api_hash,
        webhook_url: body.webhook_url,
        webhook_secret: body.webhook_secret,
        events: body.events,
        auto_connect: body.auto_connect,
        created_at: now(),
    };
    state.db.insert_instance(&row)?;
    // abre já: cria o diretório, o session.db travado e o cliente
    let handle = state.manager.ensure(&row)?;
    state.db.audit(&auth.grant.id, "instance.create", Some(&id));
    if row.auto_connect {
        state.manager.connect(&handle);
    }
    Ok(Json(instance_json(&row, Some(&handle))))
}

#[utoipa::path(
    get, path = "/instances",
    summary = "List instances",
    description = "Lists instances visible to the credential (admins see all). Each entry carries `state` (`disconnected` / `qr` / `connected` / `logged_out`), pairing status, the linked device (`me`) and the webhook configuration. **Scope:** `instances:read`.",
    responses((status = 200, description = "Instances visible to the credential")),
    tag = "instances", security(("bearer" = []), ("api_key" = []))
)]
pub async fn list(State(state): State<AppState>, auth: Auth) -> ApiResult<Json<Vec<Value>>> {
    auth.require("instances:read")?;
    let rows = state.db.list_instances()?;
    let out = rows
        .iter()
        .filter(|r| {
            auth.grant.scopes.iter().any(|s| s == "admin")
                || auth.grant.instances.iter().any(|i| i == "*" || i == &r.id)
        })
        .map(|r| instance_json(r, state.manager.get(&r.id).as_ref()))
        .collect();
    Ok(Json(out))
}

#[utoipa::path(
    get, path = "/instances/{id}",
    summary = "Get instance",
    description = "Details of a single instance, same shape as the list entries. **Scope:** `instances:read`.",
    params(("id" = String, Path, description = "Instance id", example = "store-1")),
    responses((status = 200, description = "Instance details"), (status = 404, description = "Instance not found")),
    tag = "instances", security(("bearer" = []), ("api_key" = []))
)]
pub async fn get_one(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    auth.require("instances:read")?;
    let handle = state.instance(&auth, &id)?;
    let row = state
        .db
        .get_instance(&id)?
        .ok_or_else(|| ApiError::not_found("instância não existe"))?;
    Ok(Json(instance_json(&row, Some(&handle))))
}

#[utoipa::path(
    patch, path = "/instances/{id}", request_body = UpdateInstance,
    summary = "Update instance",
    description = "Partially updates webhook configuration and `auto_connect`. Absent fields are unchanged; explicit `null` clears `webhook_url`/`webhook_secret`. The webhook dispatcher picks up the new configuration without restarting. **Scope:** `instances:write`.",
    params(("id" = String, Path, description = "Instance id")),
    responses((status = 200, description = "Instance updated"), (status = 404, description = "Instance not found")),
    tag = "instances", security(("bearer" = []), ("api_key" = []))
)]
pub async fn update(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
    Json(body): Json<UpdateInstance>,
) -> ApiResult<Json<Value>> {
    auth.require("instances:write")?;
    let handle = state.instance(&auth, &id)?;
    let mut row = state
        .db
        .get_instance(&id)?
        .ok_or_else(|| ApiError::not_found("instância não existe"))?;
    if let Some(v) = body.webhook_url {
        if let Some(u) = &v {
            crate::webhook::validate_url_syntax(u, state.config.allow_private_urls)?;
        }
        row.webhook_url = v;
    }
    if let Some(v) = body.webhook_secret {
        row.webhook_secret = v;
    }
    if let Some(v) = body.events {
        row.events = v;
    }
    if let Some(v) = body.auto_connect {
        row.auto_connect = v;
    }
    state.db.update_instance(&row)?;
    // mantém o dispatcher enxergando a config nova sem reiniciar a task
    handle.set_webhook(WebhookCfg {
        url: row.webhook_url.clone(),
        secret: row.webhook_secret.clone(),
        events: row.events.clone(),
    });
    state.db.audit(&auth.grant.id, "instance.update", Some(&id));
    Ok(Json(instance_json(&row, Some(&handle))))
}

#[utoipa::path(
    delete, path = "/instances/{id}",
    summary = "Delete instance",
    description = "Disconnects, releases the `flock` lock and **erases the whole instance directory** — session keys, chat history and media included. This is irreversible; the WhatsApp linked-device session is **not** revoked server-side (use `POST .../logout` first if you want that). **Scope:** `instances:write`.",
    params(("id" = String, Path, description = "Instance id")),
    responses((status = 200, description = "Instance removed (directory erased)"), (status = 404, description = "Instance not found")),
    tag = "instances", security(("bearer" = []), ("api_key" = []))
)]
pub async fn remove(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    auth.require("instances:write")?;
    if !valid_instance_id(&id) {
        return Err(ApiError::bad_request("id de instância inválido"));
    }
    auth.require_instance(&id)?;
    if state.db.get_instance(&id)?.is_none() {
        return Err(ApiError::not_found("instância não existe"));
    }
    if let Some(h) = state.manager.get(&id) {
        state.manager.disconnect(&h).await;
    }
    // remove do banco primeiro para evitar reabertura concorrente antes de remover o diretório
    state.db.delete_instance(&id)?;
    // solta o handle (aborta tasks e libera flock) antes de apagar o diretório
    state.manager.drop_handle(&id);
    let dir = state.config.data_dir.join("instances").join(&id);
    if dir.exists() {
        std::fs::remove_dir_all(&dir).map_err(|e| {
            tracing::error!("remover diretório da instância {id}: {e}");
            ApiError::internal("falha ao remover diretório da instância")
        })?;
    }
    state.db.audit(&auth.grant.id, "instance.delete", Some(&id));
    Ok(Json(json!({"deleted": true})))
}

#[utoipa::path(
    get, path = "/instances/{id}/qr",
    summary = "Get pairing QR code",
    description = "Returns the current pairing code both as the raw string (`qr` — compose it into any QR renderer) and as a ready-made SVG. Codes rotate roughly every 20s while pairing; `age_secs` tells how old this one is. Poll this endpoint or subscribe to `qr` events over SSE.\n\
\n\
Fails with 409 unless the instance is in the `qr` state. **Scope:** `instances:write` — whoever holds the QR controls the pairing, so it is treated as a write operation.",
    params(("id" = String, Path, description = "Instance id")),
    responses(
        (status = 200, description = "Current QR (expires in ~20s)"),
        (status = 409, description = "Instance is not in pairing state"),
    ),
    tag = "instances", security(("bearer" = []), ("api_key" = []))
)]
pub async fn qr(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    auth.require("instances:write")?;
    let handle = state.instance(&auth, &id)?;
    let qr = handle.qr.read().unwrap_or_else(|e| e.into_inner()).clone();
    let Some((code, at)) = qr else {
        return Err(ApiError::conflict(format!(
            "instância não está em pareamento (estado: {})",
            handle.state().as_str()
        )));
    };
    let age = at.elapsed().as_secs();
    let svg = qrcode::QrCode::new(code.as_bytes()).ok().map(|q| {
        q.render::<qrcode::render::svg::Color>()
            .min_dimensions(256, 256)
            .build()
    });
    Ok(Json(json!({"qr": code, "svg": svg, "age_secs": age})))
}

#[utoipa::path(
    post, path = "/instances/{id}/connect",
    summary = "Connect instance",
    description = "Starts the WhatsApp connection in the background. Unpaired instances go to the `qr` state; paired ones go straight to `connected` after the initial sync. **Scope:** `instances:write`.",
    params(("id" = String, Path, description = "Instance id")),
    responses((status = 200, description = "Connection started in background")),
    tag = "instances", security(("bearer" = []), ("api_key" = []))
)]
pub async fn connect(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    auth.require("instances:write")?;
    let handle = state.instance(&auth, &id)?;
    state.manager.connect(&handle);
    state
        .db
        .audit(&auth.grant.id, "instance.connect", Some(&id));
    Ok(Json(json!({"status": handle.state().as_str()})))
}

#[utoipa::path(
    post, path = "/instances/{id}/disconnect",
    summary = "Disconnect instance",
    description = "Closes the WhatsApp connection and **inhibits the auto-reconnect driver** — the instance stays offline until `connect` is called (or the process restarts with `auto_connect`). Session keys are preserved. **Scope:** `instances:write`.",
    params(("id" = String, Path, description = "Instance id")),
    responses((status = 200, description = "Disconnected")),
    tag = "instances", security(("bearer" = []), ("api_key" = []))
)]
pub async fn disconnect(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    auth.require("instances:write")?;
    let handle = state.instance(&auth, &id)?;
    state.manager.disconnect(&handle).await;
    state
        .db
        .audit(&auth.grant.id, "instance.disconnect", Some(&id));
    Ok(Json(json!({"status": "disconnected"})))
}

#[utoipa::path(
    post, path = "/instances/{id}/logout",
    summary = "Log out instance",
    description = "Disconnects and wipes the local account credentials — the phone shows the linked device as logged out. To use the instance again a new QR pairing is required. Chat history in the store is preserved; only key material is wiped. **Scope:** `instances:write`.",
    params(("id" = String, Path, description = "Instance id")),
    responses((status = 200, description = "Session wiped — pair again")),
    tag = "instances", security(("bearer" = []), ("api_key" = []))
)]
pub async fn logout(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    auth.require("instances:write")?;
    let handle = state.instance(&auth, &id)?;
    state.manager.disconnect(&handle).await;
    if let Err(e) = handle.backend.logout().await {
        tracing::warn!("logout remoto da instância {id}: {e} — limpando localmente mesmo assim");
        let _ = handle.store.wipe_account();
    }
    *handle.state.write().unwrap_or_else(|e| e.into_inner()) = InstanceState::LoggedOut;
    state.db.audit(&auth.grant.id, "instance.logout", Some(&id));
    Ok(Json(json!({"status": "logged_out"})))
}

// ----------------------------------------------------------------------
// Autenticação Telegram — fluxos QR, telefone+código+2FA e bot token.
// Todos exigem `instances:write`: controlam credenciais da instância.
// ----------------------------------------------------------------------

fn tg_only(handle: &InstanceHandle) -> ApiResult<()> {
    if handle.platform != rz_hub::Platform::Telegram {
        return Err(ApiError::bad_request(
            "rota de autenticação telegram em instância whatsapp",
        ));
    }
    Ok(())
}

#[utoipa::path(
    post, path = "/instances/{id}/auth/qr",
    summary = "Start Telegram QR login",
    description = "Starts (or restarts) Telegram QR-code login and returns the `tg://login?token=...` URL. Render it as a QR — the user scans it in Telegram → Settings → Devices. The token rotates; poll `GET /instances/{id}/qr` or subscribe to `qr` events. **Scope:** `instances:write`.",
    params(("id" = String, Path, description = "Instance id")),
    responses(
        (status = 200, description = "QR login token issued"),
        (status = 400, description = "Not a Telegram instance"),
    ),
    tag = "instances", security(("bearer" = []), ("api_key" = []))
)]
pub async fn tg_auth_qr(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    auth.require("instances:write")?;
    let handle = state.instance(&auth, &id)?;
    tg_only(&handle)?;
    let url = handle
        .backend
        .tg_auth_qr()
        .await
        .map_err(|e| ApiError::upstream(e.to_string()))?;
    Ok(Json(json!({"qr": url})))
}

#[derive(Deserialize, ToSchema)]
pub struct TgPhone {
    /// Phone number in international format.
    #[schema(example = "+5511999999999")]
    pub phone: String,
}

#[utoipa::path(
    post, path = "/instances/{id}/auth/phone", request_body = TgPhone,
    summary = "Send Telegram login code",
    description = "Sends the login code to the phone number (SMS or Telegram app, depending on the account). The instance moves to `tg_awaiting_code`. **Scope:** `instances:write`.",
    params(("id" = String, Path, description = "Instance id")),
    responses((status = 200, description = "Code sent"), (status = 400, description = "Not a Telegram instance or invalid phone")),
    tag = "instances", security(("bearer" = []), ("api_key" = []))
)]
pub async fn tg_auth_phone(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
    Json(body): Json<TgPhone>,
) -> ApiResult<Json<Value>> {
    auth.require("instances:write")?;
    let handle = state.instance(&auth, &id)?;
    tg_only(&handle)?;
    handle
        .backend
        .tg_auth_phone(&body.phone)
        .await
        .map_err(|e| ApiError::upstream(e.to_string()))?;
    Ok(Json(json!({"status": "tg_awaiting_code"})))
}

#[derive(Deserialize, ToSchema)]
pub struct TgCode {
    /// The numeric code the user received.
    #[schema(example = "12345")]
    pub code: String,
}

#[utoipa::path(
    post, path = "/instances/{id}/auth/code", request_body = TgCode,
    summary = "Submit Telegram login code",
    description = "Validates the login code. Returns `authorized` when login completes, or `tg_awaiting_password` (+ `password_hint`) when the account has cloud 2FA enabled — continue with `POST .../auth/password`. **Scope:** `instances:write`.",
    params(("id" = String, Path, description = "Instance id")),
    responses((status = 200, description = "Login advanced — inspect `status`"), (status = 400, description = "Not a Telegram instance")),
    tag = "instances", security(("bearer" = []), ("api_key" = []))
)]
pub async fn tg_auth_code(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
    Json(body): Json<TgCode>,
) -> ApiResult<Json<Value>> {
    auth.require("instances:write")?;
    let handle = state.instance(&auth, &id)?;
    tg_only(&handle)?;
    let outcome = handle
        .backend
        .tg_auth_code(&body.code)
        .await
        .map_err(|e| ApiError::upstream(e.to_string()))?;
    Ok(Json(auth_outcome_json(outcome)))
}

#[derive(Deserialize, ToSchema)]
pub struct TgPassword {
    /// Cloud password (2FA).
    pub password: String,
}

#[utoipa::path(
    post, path = "/instances/{id}/auth/password", request_body = TgPassword,
    summary = "Submit Telegram 2FA password",
    description = "Validates the cloud password with SRP — never transmitted in plain text. Returns `authorized` on success. **Scope:** `instances:write`.",
    params(("id" = String, Path, description = "Instance id")),
    responses((status = 200, description = "Password validated"), (status = 400, description = "Not a Telegram instance")),
    tag = "instances", security(("bearer" = []), ("api_key" = []))
)]
pub async fn tg_auth_password(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
    Json(body): Json<TgPassword>,
) -> ApiResult<Json<Value>> {
    auth.require("instances:write")?;
    let handle = state.instance(&auth, &id)?;
    tg_only(&handle)?;
    let outcome = handle
        .backend
        .tg_auth_password(&body.password)
        .await
        .map_err(|e| ApiError::upstream(e.to_string()))?;
    Ok(Json(auth_outcome_json(outcome)))
}

#[derive(Deserialize, ToSchema)]
pub struct TgBotToken {
    /// Bot token from @BotFather (`123456:ABC-DEF...`).
    #[schema(example = "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11")]
    pub bot_token: String,
}

#[utoipa::path(
    post, path = "/instances/{id}/auth/bot", request_body = TgBotToken,
    summary = "Login as Telegram bot",
    description = "Authenticates the instance as a bot using its @BotFather token — no phone or QR needed. Bots have API restrictions (cannot create groups with arbitrary users, etc). **Scope:** `instances:write`.",
    params(("id" = String, Path, description = "Instance id")),
    responses((status = 200, description = "Bot authenticated"), (status = 400, description = "Not a Telegram instance or invalid token")),
    tag = "instances", security(("bearer" = []), ("api_key" = []))
)]
pub async fn tg_auth_bot(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
    Json(body): Json<TgBotToken>,
) -> ApiResult<Json<Value>> {
    auth.require("instances:write")?;
    let handle = state.instance(&auth, &id)?;
    tg_only(&handle)?;
    let outcome = handle
        .backend
        .tg_auth_bot(&body.bot_token)
        .await
        .map_err(|e| ApiError::upstream(e.to_string()))?;
    Ok(Json(auth_outcome_json(outcome)))
}

fn auth_outcome_json(outcome: rz_telegram::AuthOutcome) -> Value {
    use rz_telegram::AuthOutcome as A;
    match outcome {
        A::Done => json!({"status": "authorized"}),
        A::NeedPassword { hint } => json!({
            "status": "tg_awaiting_password",
            "password_hint": hint,
        }),
        A::NeedCode => json!({
            "status": "tg_awaiting_code",
            "hint": "código incorreto ou expirado — reenvie ou tente novamente",
        }),
    }
}

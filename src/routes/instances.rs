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
    /// `[a-z0-9_-]{2,48}`; ausente = gerado (`i_<hex>`)
    pub id: Option<String>,
    pub webhook_url: Option<String>,
    /// nunca devolvido pelas respostas
    pub webhook_secret: Option<String>,
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default = "default_true")]
    pub auto_connect: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize, ToSchema)]
pub struct UpdateInstance {
    pub webhook_url: Option<Option<String>>,
    pub webhook_secret: Option<Option<String>>,
    pub events: Option<Vec<String>>,
    pub auto_connect: Option<bool>,
}

fn instance_json(row: &InstanceRow, handle: Option<&Arc<InstanceHandle>>) -> Value {
    let (state, paired, me) = match handle {
        Some(h) => {
            let dev = h.client.device();
            (
                h.state().as_str(),
                h.client.is_paired(),
                json!({"jid": dev.jid, "lid": dev.lid, "push_name": dev.push_name}),
            )
        }
        None => ("disconnected", false, Value::Null),
    };
    json!({
        "id": row.id,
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
    responses((status = 200, description = "Instância criada")),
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
        if !(u.starts_with("http://") || u.starts_with("https://")) {
            return Err(ApiError::bad_request("webhook_url deve ser http(s)"));
        }
    }
    let row = InstanceRow {
        id: id.clone(),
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
    responses((status = 200, description = "Instâncias visíveis à credencial")),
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
    responses((status = 200, description = "Detalhes da instância"), (status = 404)),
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
    responses((status = 200, description = "Instância atualizada")),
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
            if !(u.starts_with("http://") || u.starts_with("https://")) {
                return Err(ApiError::bad_request("webhook_url deve ser http(s)"));
            }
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
    responses((status = 200, description = "Instância removida (diretório apagado)")),
    tag = "instances", security(("bearer" = []), ("api_key" = []))
)]
pub async fn remove(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    auth.require("instances:write")?;
    auth.require_instance(&id)?;
    if state.db.get_instance(&id)?.is_none() {
        return Err(ApiError::not_found("instância não existe"));
    }
    if let Some(h) = state.manager.get(&id) {
        state.manager.disconnect(&h).await;
    }
    // solta o flock antes de apagar o diretório
    state.manager.drop_handle(&id);
    state.db.delete_instance(&id)?;
    let dir = state.config.data_dir.join("instances").join(&id);
    if dir.exists() {
        std::fs::remove_dir_all(&dir)
            .map_err(|e| ApiError::internal(format!("remover diretório: {e}")))?;
    }
    state.db.audit(&auth.grant.id, "instance.delete", Some(&id));
    Ok(Json(json!({"deleted": true})))
}

#[utoipa::path(
    get, path = "/instances/{id}/qr",
    responses((status = 200, description = "QR atual (expira em ~20s)"), (status = 409)),
    tag = "instances", security(("bearer" = []), ("api_key" = []))
)]
pub async fn qr(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    auth.require("instances:read")?;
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
    responses((status = 200, description = "Conexão iniciada em background")),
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
    responses((status = 200, description = "Desconectado")),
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
    responses((status = 200, description = "Sessão apagada — parear de novo")),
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
    handle
        .store
        .wipe_account()
        .map_err(|e| ApiError::internal(format!("wipe: {e}")))?;
    *handle.state.write().unwrap_or_else(|e| e.into_inner()) = InstanceState::LoggedOut;
    state.db.audit(&auth.grant.id, "instance.logout", Some(&id));
    Ok(Json(json!({"status": "logged_out"})))
}

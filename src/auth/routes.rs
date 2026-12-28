//! Rotas `/oauth/token` e `/admin/*`.

use axum::extract::{Path, Request, State};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use utoipa::ToSchema;

use super::{Auth, ALL_SCOPES};
use crate::db::{now, GrantInfo};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

#[derive(Deserialize, ToSchema)]
pub struct TokenRequest {
    pub grant_type: String,
    pub client_id: String,
    pub client_secret: String,
}

#[derive(serde::Serialize, ToSchema)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
}

/// Aceita JSON ou `application/x-www-form-urlencoded` (padrão OAuth2).
async fn parse_token_request(req: Request) -> ApiResult<TokenRequest> {
    let is_form = req
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/x-www-form-urlencoded"));
    let body = axum::body::to_bytes(req.into_body(), 64 * 1024)
        .await
        .map_err(|e| ApiError::bad_request(format!("corpo ilegível: {e}")))?;
    if is_form {
        serde_urlencoded::from_bytes(&body)
            .map_err(|e| ApiError::bad_request(format!("form inválido: {e}")))
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| ApiError::bad_request(format!("json inválido: {e}")))
    }
}

#[utoipa::path(
    post, path = "/oauth/token",
    request_body = TokenRequest,
    responses(
        (status = 200, description = "Token emitido", body = TokenResponse),
        (status = 401, description = "Credenciais inválidas"),
    ),
    tag = "auth"
)]
pub async fn token(State(state): State<AppState>, req: Request) -> ApiResult<Json<TokenResponse>> {
    let form = parse_token_request(req).await?;
    if form.grant_type != "client_credentials" {
        return Err(ApiError::bad_request(
            "grant_type deve ser client_credentials",
        ));
    }
    let grant = state
        .db
        .verify_client(&form.client_id, &form.client_secret)?
        .ok_or_else(|| ApiError::unauthorized("client_id ou client_secret inválidos"))?;
    let (access_token, expires_in) = super::issue_jwt(
        &state.config.jwt_secret,
        &grant,
        state.config.token_ttl_secs,
    )?;
    state.db.audit(&grant.id, "oauth.token", Some(&grant.id));
    Ok(Json(TokenResponse {
        access_token,
        token_type: "Bearer".into(),
        expires_in,
    }))
}

// ---------- admin ----------

#[derive(Deserialize, ToSchema)]
pub struct CreateClient {
    pub name: String,
    /// `None`/vazio = todos os escopos? não — padrão seguro: somente os listados
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub instances: Vec<String>,
    /// ids/segredos fixos são usados só no bootstrap interno
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

#[derive(Deserialize, ToSchema)]
pub struct CreateApiKey {
    pub name: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub instances: Vec<String>,
    /// unix epoch opcional
    pub expires_at: Option<i64>,
}

fn validate_scopes(scopes: &[String]) -> ApiResult<()> {
    for s in scopes {
        if !ALL_SCOPES.contains(&s.as_str()) {
            return Err(ApiError::bad_request(format!("escopo desconhecido: {s}")));
        }
    }
    Ok(())
}

/// Bootstrap: primeiro cliente admin do sistema. Chamado no startup quando
/// a tabela está vazia; devolve `(id, secret)` para log único.
pub fn bootstrap_admin(
    db: &crate::db::Db,
    id: Option<&str>,
    secret: Option<&str>,
) -> ApiResult<Option<(String, String)>> {
    if db.client_count()? > 0 {
        return Ok(None);
    }
    let admin = vec![super::SCOPE_ADMIN.to_string()];
    let all = vec!["*".to_string()];
    let fixed = id.zip(secret);
    let (cid, csecret) = db.create_client("bootstrap-admin", &admin, &all, fixed)?;
    db.audit("system", "admin.bootstrap", Some(&cid));
    Ok(Some((cid, csecret)))
}

#[utoipa::path(
    post, path = "/admin/clients",
    request_body = CreateClient,
    responses((status = 200, description = "Cliente criado; segredo exibido uma única vez")),
    tag = "admin", security(("bearer" = ["admin"]))
)]
pub async fn create_client(
    State(state): State<AppState>,
    auth: Auth,
    Json(body): Json<CreateClient>,
) -> ApiResult<Json<Value>> {
    auth.require(super::SCOPE_ADMIN)?;
    validate_scopes(&body.scopes)?;
    let fixed = match (&body.client_id, &body.client_secret) {
        (Some(i), Some(s)) => Some((i.as_str(), s.as_str())),
        (None, None) => None,
        _ => {
            return Err(ApiError::bad_request(
                "client_id e client_secret vêm juntos",
            ))
        }
    };
    let instances = if body.instances.is_empty() {
        vec!["*".into()]
    } else {
        body.instances
    };
    let (id, secret) = state
        .db
        .create_client(&body.name, &body.scopes, &instances, fixed)?;
    state
        .db
        .audit(&auth.grant.id, "admin.client.create", Some(&id));
    Ok(Json(json!({
        "id": id, "name": body.name, "secret": secret,
        "scopes": body.scopes, "instances": instances,
    })))
}

#[utoipa::path(
    get, path = "/admin/clients",
    responses((status = 200, description = "Clientes OAuth")),
    tag = "admin", security(("bearer" = ["admin"]))
)]
pub async fn list_clients(
    State(state): State<AppState>,
    auth: Auth,
) -> ApiResult<Json<Vec<GrantInfo>>> {
    auth.require(super::SCOPE_ADMIN)?;
    Ok(Json(state.db.list_clients()?))
}

#[utoipa::path(
    delete, path = "/admin/clients/{id}",
    responses((status = 200, description = "Cliente revogado")),
    tag = "admin", security(("bearer" = ["admin"]))
)]
pub async fn revoke_client(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    auth.require(super::SCOPE_ADMIN)?;
    if !state.db.revoke_client(&id)? {
        return Err(ApiError::not_found("cliente não encontrado ou já revogado"));
    }
    state
        .db
        .audit(&auth.grant.id, "admin.client.revoke", Some(&id));
    Ok(Json(json!({"revoked": true})))
}

#[utoipa::path(
    post, path = "/admin/api-keys",
    request_body = CreateApiKey,
    responses((status = 200, description = "API key criada; chave exibida uma única vez")),
    tag = "admin", security(("bearer" = ["admin"]))
)]
pub async fn create_api_key(
    State(state): State<AppState>,
    auth: Auth,
    Json(body): Json<CreateApiKey>,
) -> ApiResult<Json<Value>> {
    auth.require(super::SCOPE_ADMIN)?;
    validate_scopes(&body.scopes)?;
    if body.expires_at.is_some_and(|e| e <= now()) {
        return Err(ApiError::bad_request("expires_at já passou"));
    }
    let instances = if body.instances.is_empty() {
        vec!["*".into()]
    } else {
        body.instances
    };
    let (id, key) =
        state
            .db
            .create_api_key(&body.name, &body.scopes, &instances, body.expires_at)?;
    state
        .db
        .audit(&auth.grant.id, "admin.apikey.create", Some(&id));
    Ok(Json(json!({
        "id": id, "name": body.name, "key": key,
        "scopes": body.scopes, "instances": instances,
        "expires_at": body.expires_at,
    })))
}

#[utoipa::path(
    get, path = "/admin/api-keys",
    responses((status = 200, description = "API keys")),
    tag = "admin", security(("bearer" = ["admin"]))
)]
pub async fn list_api_keys(
    State(state): State<AppState>,
    auth: Auth,
) -> ApiResult<Json<Vec<GrantInfo>>> {
    auth.require(super::SCOPE_ADMIN)?;
    Ok(Json(state.db.list_api_keys()?))
}

#[utoipa::path(
    delete, path = "/admin/api-keys/{id}",
    responses((status = 200, description = "API key revogada")),
    tag = "admin", security(("bearer" = ["admin"]))
)]
pub async fn revoke_api_key(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    auth.require(super::SCOPE_ADMIN)?;
    if !state.db.revoke_api_key(&id)? {
        return Err(ApiError::not_found("api key não encontrada ou já revogada"));
    }
    state
        .db
        .audit(&auth.grant.id, "admin.apikey.revoke", Some(&id));
    Ok(Json(json!({"revoked": true})))
}

#[utoipa::path(
    get, path = "/admin/audit",
    params(("limit" = Option<u32>, Query, description = "máximo de entradas (padrão 100)")),
    responses((status = 200, description = "Trilha de auditoria")),
    tag = "admin", security(("bearer" = ["admin"]))
)]
pub async fn audit(
    State(state): State<AppState>,
    auth: Auth,
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> ApiResult<Json<Vec<Value>>> {
    auth.require(super::SCOPE_ADMIN)?;
    let limit = q
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(100u32)
        .min(1000);
    Ok(Json(state.db.recent_audit(limit)?))
}

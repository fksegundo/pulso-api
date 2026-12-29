//! Rotas `/oauth/token` e `/admin/*`.

use axum::extract::{Path, Request, State};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use utoipa::ToSchema;

use super::{valid_client_id, Auth, ALL_SCOPES};
use crate::db::{now, GrantInfo};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

#[derive(Deserialize, ToSchema)]
pub struct TokenRequest {
    /// Must be `client_credentials`.
    #[schema(example = "client_credentials")]
    pub grant_type: String,
    /// OAuth client id issued by `POST /admin/clients` (or the bootstrap admin).
    #[schema(example = "admin")]
    pub client_id: String,
    /// Client secret shown once at creation time.
    pub client_secret: String,
}

#[derive(serde::Serialize, ToSchema)]
pub struct TokenResponse {
    /// HS256 JWT. Send as `Authorization: Bearer <token>`.
    pub access_token: String,
    /// Always `Bearer`.
    #[schema(example = "Bearer")]
    pub token_type: String,
    /// Token lifetime in seconds (`PULSO_TOKEN_TTL_SECS`, default 900).
    #[schema(example = 900)]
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
    summary = "Issue an access token",
    description = "OAuth2 `client_credentials` grant. Accepts JSON **or** `application/x-www-form-urlencoded`.\n\
\n\
The returned JWT carries `sub`, `scopes`, `instances`, `iat` and `exp` claims and must be sent as `Authorization: Bearer <token>`.\n\
\n\
Tokens are validated against the database on every request: revoking the client (DELETE `/admin/clients/{id}`) invalidates its tokens **immediately**, before expiry.
```bash
curl -s localhost:8080/oauth/token \\
  -d grant_type=client_credentials \\
  -d client_id=admin -d client_secret=<secret>
```",
    responses(
        (status = 200, description = "Token issued", body = TokenResponse),
        (status = 400, description = "Invalid payload or wrong `grant_type`"),
        (status = 401, description = "Invalid or revoked credentials"),
        (status = 429, description = "Too many failed attempts for this client_id — retry after 5 minutes"),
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
    let safe_cid: String = form.client_id.chars().take(64).collect();
    if state.throttle.blocked(&safe_cid) {
        state.db.audit(&safe_cid, "oauth.token.throttled", None);
        return Err(ApiError::too_many(format!(
            "tentativas demais para este client_id — aguarde {}s",
            super::FAIL_WINDOW_SECS
        )));
    }
    // Argon2id roda em spawn_blocking limitado por semáforo para não travar o runtime Tokio
    let _permit = state
        .argon_sem
        .acquire()
        .await
        .map_err(|_| ApiError::internal("semáforo de autenticação fechado"))?;
    let db = std::sync::Arc::clone(&state.db);
    let cid = form.client_id.clone();
    let csec = form.client_secret.clone();
    let verified = tokio::task::spawn_blocking(move || db.verify_client(&cid, &csec))
        .await
        .map_err(|_| ApiError::internal("falha interna na verificação de credencial"))??;
    drop(_permit);
    let grant = match verified {
        Some(g) => {
            state.throttle.record_success(&safe_cid);
            g
        }
        None => {
            // auditoria sem segredo — visibilidade de força bruta
            state.throttle.record_failure(&safe_cid);
            state.db.audit(&safe_cid, "oauth.token.failed", None);
            return Err(ApiError::unauthorized(
                "client_id ou client_secret inválidos",
            ));
        }
    };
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
    /// Human-readable label (audit trail).
    #[schema(example = "erp-integration")]
    pub name: String,
    /// Granted scopes. Empty means **no scopes** (safe default). Valid values:
    /// `admin`, `instances:read`, `instances:write`, `messages:send`,
    /// `messages:read`, `groups:write`, `events:subscribe`.
    #[serde(default)]
    #[schema(example = json!(["instances:read", "messages:send"]))]
    pub scopes: Vec<String>,
    /// Instance allowlist. Empty or `["*"]` means every instance.
    #[serde(default)]
    #[schema(example = json!(["*"]))]
    pub instances: Vec<String>,
    /// Optional fixed credentials (both or neither). When omitted a random
    /// pair is generated and returned once.
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

#[derive(Deserialize, ToSchema)]
pub struct CreateApiKey {
    /// Human-readable label (audit trail).
    #[schema(example = "ci-bot")]
    pub name: String,
    /// Granted scopes (same vocabulary as OAuth clients).
    #[serde(default)]
    #[schema(example = json!(["messages:send"]))]
    pub scopes: Vec<String>,
    /// Instance allowlist. Empty or `["*"]` means every instance.
    #[serde(default)]
    #[schema(example = json!(["store-1"]))]
    pub instances: Vec<String>,
    /// Optional expiry as unix epoch seconds. Expired keys are rejected with 401.
    #[schema(example = 1893456000)]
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
    let fixed = match (id, secret) {
        (Some(i), Some(s)) => {
            if !valid_client_id(i) {
                return Err(ApiError::bad_request(
                    "PULSO_ADMIN_CLIENT_ID inválido: use [a-zA-Z0-9._-]{2,64}",
                ));
            }
            if s.len() < 12 {
                return Err(ApiError::bad_request(
                    "PULSO_ADMIN_CLIENT_SECRET deve ter pelo menos 12 caracteres",
                ));
            }
            if s.len() < 16 {
                tracing::warn!(
                    "PULSO_ADMIN_CLIENT_SECRET curto (<16 chars) — prefira um segredo aleatório longo"
                );
            }
            Some((i, s))
        }
        (None, None) => None,
        _ => return Err(ApiError::bad_request(
            "PULSO_ADMIN_CLIENT_ID e PULSO_ADMIN_CLIENT_SECRET vêm juntos — defina ambos ou nenhum",
        )),
    };
    let user_provided = fixed.is_some();
    let (cid, csecret) = db.create_client("bootstrap-admin", &admin, &all, fixed)?;
    db.audit("system", "admin.bootstrap", Some(&cid));
    // segredo fornecido pelo usuário não vai para o stdout — ele já o conhece
    if user_provided {
        return Ok(Some((cid, String::new())));
    }
    Ok(Some((cid, csecret)))
}

#[utoipa::path(
    post, path = "/admin/clients",
    request_body = CreateClient,
    summary = "Create OAuth client",
    description = "Creates a `client_credentials` OAuth client. **The secret is returned only in this response** — store it now. Secrets are persisted as Argon2id hashes. Requires the `admin` scope; the action is recorded in the audit trail.",
    responses(
        (status = 200, description = "Client created; secret shown exactly once"),
        (status = 400, description = "Unknown scope or mismatched fixed credentials"),
        (status = 403, description = "Missing `admin` scope"),
    ),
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
        (Some(i), Some(s)) => {
            if !valid_client_id(i) {
                return Err(ApiError::bad_request(
                    "client_id inválido: use [a-zA-Z0-9._-]{2,64}",
                ));
            }
            if s.len() < 12 {
                return Err(ApiError::bad_request(
                    "client_secret fixo deve ter pelo menos 12 caracteres",
                ));
            }
            if s.len() < 16 {
                tracing::warn!(
                    "cliente '{}': segredo fixo curto (<16 chars) — prefira gerar aleatório",
                    i
                );
            }
            Some((i.as_str(), s.as_str()))
        }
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
    summary = "List OAuth clients",
    description = "Lists every OAuth client with id, name, scopes, instance allowlist and revocation status. Secrets are never included.",
    responses((status = 200, description = "OAuth clients"), (status = 403, description = "Missing `admin` scope")),
    tag = "admin", security(("bearer" = ["admin"]))
)]
pub async fn list_clients(
    State(state): State<AppState>,
    auth: Auth,
) -> ApiResult<Json<Vec<GrantInfo>>> {
    auth.require(super::SCOPE_ADMIN)?;
    Ok(Json(state.db.list_clients()?))
}

#[derive(Deserialize, ToSchema)]
pub struct UpdateClient {
    pub name: Option<String>,
    pub scopes: Option<Vec<String>>,
    pub instances: Option<Vec<String>>,
    /// When `true`, generates a new secret and returns it once.
    #[serde(default)]
    pub rotate_secret: bool,
}

#[utoipa::path(
    patch, path = "/admin/clients/{id}", request_body = UpdateClient,
    summary = "Update OAuth client",
    description = "Updates name, scopes or instance allowlist of an active OAuth client, and optionally rotates its secret without revoking the client id. **Scope:** `admin`.",
    params(("id" = String, Path, description = "Client id")),
    responses((status = 200, description = "Client updated"), (status = 404, description = "Client not found or revoked")),
    tag = "admin", security(("bearer" = ["admin"]))
)]
pub async fn update_client(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
    Json(body): Json<UpdateClient>,
) -> ApiResult<Json<Value>> {
    auth.require(super::SCOPE_ADMIN)?;
    if let Some(ref scopes) = body.scopes {
        validate_scopes(scopes)?;
    }
    let instances = body
        .instances
        .map(|v| if v.is_empty() { vec!["*".into()] } else { v });
    let Some(rotated) = state.db.update_client(
        &id,
        body.name.as_deref(),
        body.scopes.as_deref(),
        instances.as_deref(),
        body.rotate_secret,
    )?
    else {
        return Err(ApiError::not_found("cliente não encontrado ou já revogado"));
    };
    state
        .db
        .audit(&auth.grant.id, "admin.client.update", Some(&id));
    let mut out = json!({"updated": true, "id": id});
    if let Some(sec) = rotated {
        out["secret"] = json!(sec);
    }
    Ok(Json(out))
}

#[utoipa::path(
    delete, path = "/admin/clients/{id}",
    summary = "Revoke OAuth client",
    description = "Revokes a client. Effective immediately: outstanding JWTs of this client start failing with 401 on the next request.",
    params(("id" = String, Path, description = "Client id")),
    responses(
        (status = 200, description = "Client revoked"),
        (status = 404, description = "Client not found or already revoked"),
    ),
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
    summary = "Create scoped API key",
    description = "Creates a long-lived scoped API key in the format `pk_<id>.<secret>`. **The key is returned only in this response** — only its SHA-256 is persisted.\n\
\n\
Use it either as `X-API-Key: pk_<id>.<secret>` or `Authorization: Bearer pk_<id>.<secret>` — both go through the same authorization engine as JWTs.",
    responses(
        (status = 200, description = "API key created; secret shown exactly once"),
        (status = 400, description = "Unknown scope or past `expires_at`"),
    ),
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
    summary = "List API keys",
    description = "Lists every API key with id, name, scopes, instance allowlist, expiry and revocation status. Key material is never included.",
    responses((status = 200, description = "API keys"), (status = 403, description = "Missing `admin` scope")),
    tag = "admin", security(("bearer" = ["admin"]))
)]
pub async fn list_api_keys(
    State(state): State<AppState>,
    auth: Auth,
) -> ApiResult<Json<Vec<GrantInfo>>> {
    auth.require(super::SCOPE_ADMIN)?;
    Ok(Json(state.db.list_api_keys()?))
}

#[derive(Deserialize, ToSchema)]
pub struct UpdateApiKey {
    pub name: Option<String>,
    pub scopes: Option<Vec<String>>,
    pub instances: Option<Vec<String>>,
    #[serde(default)]
    pub expires_at: Option<Option<i64>>,
}

#[utoipa::path(
    patch, path = "/admin/api-keys/{id}", request_body = UpdateApiKey,
    summary = "Update API key",
    description = "Updates name, scopes, instance allowlist or expiry of an active API key. **Scope:** `admin`.",
    params(("id" = String, Path, description = "API key id")),
    responses((status = 200, description = "API key updated"), (status = 404, description = "API key not found or revoked")),
    tag = "admin", security(("bearer" = ["admin"]))
)]
pub async fn update_api_key(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<String>,
    Json(body): Json<UpdateApiKey>,
) -> ApiResult<Json<Value>> {
    auth.require(super::SCOPE_ADMIN)?;
    if let Some(ref scopes) = body.scopes {
        validate_scopes(scopes)?;
    }
    if let Some(Some(exp)) = body.expires_at {
        if exp <= now() {
            return Err(ApiError::bad_request("expires_at já passou"));
        }
    }
    let instances = body
        .instances
        .map(|v| if v.is_empty() { vec!["*".into()] } else { v });
    if !state.db.update_api_key(
        &id,
        body.name.as_deref(),
        body.scopes.as_deref(),
        instances.as_deref(),
        body.expires_at,
    )? {
        return Err(ApiError::not_found("api key não encontrada ou já revogada"));
    }
    state
        .db
        .audit(&auth.grant.id, "admin.apikey.update", Some(&id));
    Ok(Json(json!({"updated": true, "id": id})))
}

#[utoipa::path(
    delete, path = "/admin/api-keys/{id}",
    summary = "Revoke API key",
    description = "Revokes an API key. Effective immediately — subsequent requests with it fail with 401.",
    params(("id" = String, Path, description = "API key id (the `pk_<id>` part)")),
    responses(
        (status = 200, description = "API key revoked"),
        (status = 404, description = "Key not found or already revoked"),
    ),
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
    summary = "Read the audit trail",
    description = "Returns the most recent administrative actions (token issuance, credential management, instance lifecycle), newest first. Supports pagination via `limit` and `offset`. Each entry has `ts`, `actor`, `action` and `target`.",
    params(
        ("limit" = Option<u32>, Query, description = "maximum entries (default 100, max 1000)"),
        ("offset" = Option<u32>, Query, description = "pagination offset (default 0)"),
    ),
    responses((status = 200, description = "Audit trail entries")),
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
    let offset = q.get("offset").and_then(|v| v.parse().ok()).unwrap_or(0u32);
    Ok(Json(state.db.recent_audit(limit, offset)?))
}

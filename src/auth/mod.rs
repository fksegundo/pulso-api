//! Autenticação: OAuth2 client_credentials (JWT HS256) e Scoped API Keys.
//!
//! Toda requisição autenticada resolve um `Auth` com o `Grant` da
//! credencial. JWTs são checados contra `client_active` no banco a cada
//! request — revogar um cliente derruba seus tokens na hora.

pub mod routes;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use serde::{Deserialize, Serialize};

use crate::db::{Db, Grant};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

pub const SCOPE_ADMIN: &str = "admin";
pub const ALL_SCOPES: &[&str] = &[
    "admin",
    "instances:read",
    "instances:write",
    "messages:send",
    "messages:read",
    "groups:write",
    "events:subscribe",
];

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub name: String,
    pub scopes: Vec<String>,
    pub instances: Vec<String>,
    pub iat: u64,
    pub exp: u64,
}

pub fn issue_jwt(secret: &[u8], grant: &Grant, ttl_secs: u64) -> ApiResult<(String, u64)> {
    let now = crate::db::now() as u64;
    let claims = Claims {
        sub: grant.id.clone(),
        name: grant.name.clone(),
        scopes: grant.scopes.clone(),
        instances: grant.instances.clone(),
        iat: now,
        exp: now + ttl_secs,
    };
    let token = jsonwebtoken::encode(
        &jsonwebtoken::Header::default(),
        &claims,
        &jsonwebtoken::EncodingKey::from_secret(secret),
    )
    .map_err(|e| ApiError::internal(format!("jwt: {e}")))?;
    Ok((token, ttl_secs))
}

/// Resolve o Grant da credencial apresentada (Bearer JWT ou API key).
/// Devolve o grant *fresco* do banco quando possível, para que revogação
/// e mudança de escopos valham em tempo real.
pub fn resolve(db: &Db, jwt_secret: &[u8], credential: &str) -> ApiResult<Grant> {
    if credential.starts_with("pk_") {
        return db
            .verify_api_key(credential)?
            .ok_or_else(|| ApiError::unauthorized("api key inválida, revogada ou expirada"));
    }
    let data = jsonwebtoken::decode::<Claims>(
        credential,
        &jsonwebtoken::DecodingKey::from_secret(jwt_secret),
        &jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256),
    )
    .map_err(|_| ApiError::unauthorized("token inválido ou expirado"))?;
    // revogação em tempo real: JWT válido de cliente revogado não passa
    db.client_active(&data.claims.sub)?
        .ok_or_else(|| ApiError::unauthorized("cliente revogado"))
}

/// Credencial autenticada pronta para checagem de escopo/instância.
pub struct Auth {
    pub grant: Grant,
}

impl Auth {
    /// `admin` cobre qualquer escopo específico.
    pub fn require(&self, scope: &str) -> ApiResult<()> {
        if self
            .grant
            .scopes
            .iter()
            .any(|s| s == SCOPE_ADMIN || s == scope)
        {
            Ok(())
        } else {
            Err(ApiError::forbidden(format!("escopo '{scope}' necessário")))
        }
    }

    /// Restrição `allowed_instances` da credencial (`["*"]` libera tudo).
    /// `admin` ignora a restrição — opera em nome de qualquer instância.
    pub fn require_instance(&self, id: &str) -> ApiResult<()> {
        if self.grant.scopes.iter().any(|s| s == SCOPE_ADMIN)
            || self.grant.instances.iter().any(|i| i == "*" || i == id)
        {
            Ok(())
        } else {
            Err(ApiError::forbidden(format!(
                "credencial sem acesso à instância '{id}'"
            )))
        }
    }

    /// Filtra uma lista de ids de instância pelo que a credencial enxerga.
    pub fn visible<'a>(&self, ids: impl IntoIterator<Item = &'a str>) -> Vec<String> {
        if self.grant.scopes.iter().any(|s| s == SCOPE_ADMIN)
            || self.grant.instances.iter().any(|i| i == "*")
        {
            return ids.into_iter().map(str::to_string).collect();
        }
        ids.into_iter()
            .filter(|id| self.grant.instances.iter().any(|i| i == id))
            .map(str::to_string)
            .collect()
    }
}

impl FromRequestParts<AppState> for Auth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let headers = &parts.headers;
        let credential = if let Some(k) = headers.get("x-api-key") {
            Some(
                k.to_str()
                    .map_err(|_| ApiError::unauthorized("header x-api-key inválido"))?
                    .to_string(),
            )
        } else if let Some(b) = headers.get("authorization") {
            let v = b
                .to_str()
                .map_err(|_| ApiError::unauthorized("header authorization inválido"))?;
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
                .map(str::to_string)
        } else {
            None
        };
        let credential = credential
            .ok_or_else(|| ApiError::unauthorized("credencial ausente (Bearer ou X-API-Key)"))?;
        let grant = resolve(&state.db, &state.config.jwt_secret, &credential)?;
        Ok(Auth { grant })
    }
}

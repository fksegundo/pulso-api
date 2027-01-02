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

/// Janela de throttling de falhas no endpoint de token: depois de
/// `MAX_FAILS` falhas seguidas para o mesmo `client_id`, novas tentativas
/// levam 429 até a janela expirar. Em memória — reiniciar o processo zera.
pub const MAX_FAILS: u32 = 10;
pub const FAIL_WINDOW_SECS: u64 = 300;

const MAX_THROTTLE_ENTRIES: usize = 10_000;

#[derive(Default)]
pub struct TokenThrottle(
    std::sync::Mutex<std::collections::HashMap<String, (u32, std::time::Instant)>>,
);

impl TokenThrottle {
    /// Instante em que o bloqueio expira, se o id estiver bloqueado agora.
    pub fn blocked(&self, client_id: &str) -> bool {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        match map.get(client_id) {
            Some((fails, since)) if since.elapsed().as_secs() < FAIL_WINDOW_SECS => {
                *fails >= MAX_FAILS
            }
            Some(_) => {
                map.remove(client_id);
                false
            }
            None => false,
        }
    }

    pub fn record_failure(&self, client_id: &str) {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_THROTTLE_ENTRIES {
            map.retain(|_, (_, since)| since.elapsed().as_secs() < FAIL_WINDOW_SECS);
            if map.len() >= MAX_THROTTLE_ENTRIES {
                // Evict arbitrário caso esteja sob flood ativo
                if let Some(k) = map.keys().next().cloned() {
                    map.remove(&k);
                }
            }
        }
        let key: String = client_id.chars().take(128).collect();
        let entry = map.entry(key).or_insert((0, std::time::Instant::now()));
        if entry.1.elapsed().as_secs() >= FAIL_WINDOW_SECS {
            *entry = (0, std::time::Instant::now());
        }
        entry.0 = entry.0.saturating_add(1);
    }

    pub fn record_success(&self, client_id: &str) {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(client_id);
    }
}

/// Formato aceito para client_id fixo (bootstrap por env ou criação explícita):
/// precisa ser seguro em path de URL (`DELETE /admin/clients/{id}`) e em claims.
pub fn valid_client_id(id: &str) -> bool {
    (2..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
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
    let key = jsonwebtoken::EncodingKey::from_secret(secret)
        .map_err(|e| ApiError::internal(format!("jwt key: {e}")))?;
    let token = jsonwebtoken::encode(&jsonwebtoken::Header::default(), &claims, &key)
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
    let key = jsonwebtoken::DecodingKey::from_secret(jwt_secret)
        .map_err(|_| ApiError::unauthorized("token inválido ou expirado"))?;
    let data = jsonwebtoken::decode::<Claims>(
        credential,
        &key,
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

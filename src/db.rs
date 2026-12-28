//! SQLite de controle (`auth.db`): clientes OAuth, API keys, instâncias e auditoria.
//!
//! Segredos nunca são guardados em claro: clientes OAuth usam Argon2id e API
//! keys (alta entropia) usam SHA-256.

use std::path::Path;
use std::sync::Mutex;

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use base64::Engine;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{ApiError, ApiResult};

const SCHEMA: &str = r"
CREATE TABLE IF NOT EXISTS oauth_clients (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    secret_hash TEXT NOT NULL,
    scopes TEXT NOT NULL,
    instances TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    secret_hash TEXT NOT NULL,
    scopes TEXT NOT NULL,
    instances TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    revoked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS instances (
    id TEXT PRIMARY KEY,
    webhook_url TEXT,
    webhook_secret TEXT,
    events TEXT NOT NULL DEFAULT '[]',
    auto_connect INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    ts INTEGER NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT
);
";

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn random_bytes<const N: usize>() -> ApiResult<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| ApiError::internal(format!("rng: {e}")))?;
    Ok(b)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn sha256_hex(s: &str) -> String {
    hex(&Sha256::digest(s.as_bytes()))
}

/// Comparação em tempo constante — verificadores de credencial não vazam
/// prefixo por timing.
fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn argon() -> Argon2<'static> {
    Argon2::default()
}

pub fn hash_secret(secret: &str) -> ApiResult<String> {
    let salt = SaltString::encode_b64(&random_bytes::<16>()?)
        .map_err(|e| ApiError::internal(format!("salt: {e}")))?;
    argon()
        .hash_password(secret.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| ApiError::internal(format!("argon2: {e}")))
}

fn verify_secret(secret: &str, hash: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|h| argon().verify_password(secret.as_bytes(), &h).is_ok())
}

/// Credencial resolvida (cliente OAuth ou API key).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Grant {
    pub id: String,
    pub name: String,
    pub scopes: Vec<String>,
    /// instâncias permitidas; `["*"]` = todas
    pub instances: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct GrantInfo {
    pub id: String,
    pub name: String,
    pub scopes: Vec<String>,
    pub instances: Vec<String>,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub revoked: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct InstanceRow {
    pub id: String,
    pub webhook_url: Option<String>,
    #[serde(skip)]
    pub webhook_secret: Option<String>,
    pub events: Vec<String>,
    pub auto_connect: bool,
    pub created_at: i64,
}

pub struct Db(Mutex<Connection>);

fn json_vec(s: &str) -> Vec<String> {
    serde_json::from_str(s).unwrap_or_default()
}

fn to_json(v: &[String]) -> String {
    serde_json::to_string(v).unwrap_or_else(|_| "[]".into())
}

impl Db {
    pub fn open(path: &Path) -> ApiResult<Self> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self(Mutex::new(conn)))
    }

    pub fn open_memory() -> ApiResult<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self(Mutex::new(conn)))
    }

    fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    // ---------- clientes OAuth ----------

    pub fn client_count(&self) -> ApiResult<i64> {
        Ok(self.conn().query_row(
            "SELECT COUNT(*) FROM oauth_clients WHERE revoked = 0",
            [],
            |r| r.get(0),
        )?)
    }

    /// Cria um cliente; devolve `(id, secret)`. O segredo só existe agora.
    pub fn create_client(
        &self,
        name: &str,
        scopes: &[String],
        instances: &[String],
        fixed: Option<(&str, &str)>,
    ) -> ApiResult<(String, String)> {
        let (id, secret) = match fixed {
            Some((i, s)) => (i.to_string(), s.to_string()),
            None => (
                format!("cl_{}", hex(&random_bytes::<8>()?)),
                b64(&random_bytes::<32>()?),
            ),
        };
        let hash = hash_secret(&secret)?;
        let res = self.conn().execute(
            "INSERT INTO oauth_clients (id,name,secret_hash,scopes,instances,created_at) VALUES (?,?,?,?,?,?)",
            params![id, name, hash, to_json(scopes), to_json(instances), now()],
        );
        match res {
            Ok(_) => Ok((id, secret)),
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(ApiError::conflict("client_id já existe"))
            }
            Err(e) => Err(e.into()),
        }
    }

    pub fn verify_client(&self, id: &str, secret: &str) -> ApiResult<Option<Grant>> {
        let row = self
            .conn()
            .query_row(
                "SELECT name,secret_hash,scopes,instances FROM oauth_clients WHERE id=? AND revoked=0",
                [id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?)),
            )
            .optional()?;
        let Some((name, hash, scopes, instances)) = row else {
            // gasta tempo equivalente para não revelar se o id existe
            let _ = verify_secret(secret, "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
            return Ok(None);
        };
        if !verify_secret(secret, &hash) {
            return Ok(None);
        }
        Ok(Some(Grant {
            id: id.into(),
            name,
            scopes: json_vec(&scopes),
            instances: json_vec(&instances),
        }))
    }

    /// Cliente ainda ativo (revogação vale na hora, mesmo com JWT válido).
    pub fn client_active(&self, id: &str) -> ApiResult<Option<Grant>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT name,scopes,instances FROM oauth_clients WHERE id=? AND revoked=0",
                [id],
                |r| {
                    Ok(Grant {
                        id: id.to_string(),
                        name: r.get(0)?,
                        scopes: json_vec(&r.get::<_, String>(1)?),
                        instances: json_vec(&r.get::<_, String>(2)?),
                    })
                },
            )
            .optional()?)
    }

    pub fn list_clients(&self) -> ApiResult<Vec<GrantInfo>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT id,name,scopes,instances,created_at,revoked FROM oauth_clients ORDER BY created_at",
        )?;
        let rows = st
            .query_map([], |r| {
                Ok(GrantInfo {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    scopes: json_vec(&r.get::<_, String>(2)?),
                    instances: json_vec(&r.get::<_, String>(3)?),
                    created_at: r.get(4)?,
                    expires_at: None,
                    revoked: r.get::<_, i64>(5)? != 0,
                })
            })?
            .collect::<Result<_, _>>()?;
        Ok(rows)
    }

    pub fn revoke_client(&self, id: &str) -> ApiResult<bool> {
        Ok(self.conn().execute(
            "UPDATE oauth_clients SET revoked=1 WHERE id=? AND revoked=0",
            [id],
        )? > 0)
    }

    // ---------- API keys ----------

    /// Devolve `(id, chave_completa)`. Formato: `pk_<id>.<segredo>`.
    pub fn create_api_key(
        &self,
        name: &str,
        scopes: &[String],
        instances: &[String],
        expires_at: Option<i64>,
    ) -> ApiResult<(String, String)> {
        let id = format!("pk_{}", hex(&random_bytes::<8>()?));
        let secret = b64(&random_bytes::<32>()?);
        self.conn().execute(
            "INSERT INTO api_keys (id,name,secret_hash,scopes,instances,created_at,expires_at) VALUES (?,?,?,?,?,?,?)",
            params![id, name, sha256_hex(&secret), to_json(scopes), to_json(instances), now(), expires_at],
        )?;
        Ok((id.clone(), format!("{id}.{secret}")))
    }

    pub fn verify_api_key(&self, key: &str) -> ApiResult<Option<Grant>> {
        let Some((id, secret)) = key.split_once('.') else {
            return Ok(None);
        };
        let row = self
            .conn()
            .query_row(
                "SELECT name,secret_hash,scopes,instances,expires_at FROM api_keys WHERE id=? AND revoked=0",
                [id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, Option<i64>>(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((name, hash, scopes, instances, expires)) = row else {
            return Ok(None);
        };
        if !ct_eq(&hash, &sha256_hex(secret)) || expires.is_some_and(|e| e <= now()) {
            return Ok(None);
        }
        Ok(Some(Grant {
            id: id.into(),
            name,
            scopes: json_vec(&scopes),
            instances: json_vec(&instances),
        }))
    }

    pub fn list_api_keys(&self) -> ApiResult<Vec<GrantInfo>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT id,name,scopes,instances,created_at,expires_at,revoked FROM api_keys ORDER BY created_at",
        )?;
        let rows = st
            .query_map([], |r| {
                Ok(GrantInfo {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    scopes: json_vec(&r.get::<_, String>(2)?),
                    instances: json_vec(&r.get::<_, String>(3)?),
                    created_at: r.get(4)?,
                    expires_at: r.get(5)?,
                    revoked: r.get::<_, i64>(6)? != 0,
                })
            })?
            .collect::<Result<_, _>>()?;
        Ok(rows)
    }

    pub fn revoke_api_key(&self, id: &str) -> ApiResult<bool> {
        Ok(self.conn().execute(
            "UPDATE api_keys SET revoked=1 WHERE id=? AND revoked=0",
            [id],
        )? > 0)
    }

    // ---------- instâncias ----------

    pub fn insert_instance(&self, row: &InstanceRow) -> ApiResult<()> {
        let res = self.conn().execute(
            "INSERT INTO instances (id,webhook_url,webhook_secret,events,auto_connect,created_at) VALUES (?,?,?,?,?,?)",
            params![
                row.id,
                row.webhook_url,
                row.webhook_secret,
                to_json(&row.events),
                row.auto_connect,
                row.created_at
            ],
        );
        match res {
            Ok(_) => Ok(()),
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(ApiError::conflict(format!(
                    "instância '{}' já existe",
                    row.id
                )))
            }
            Err(e) => Err(e.into()),
        }
    }

    fn map_instance(r: &rusqlite::Row<'_>) -> rusqlite::Result<InstanceRow> {
        Ok(InstanceRow {
            id: r.get(0)?,
            webhook_url: r.get(1)?,
            webhook_secret: r.get(2)?,
            events: json_vec(&r.get::<_, String>(3)?),
            auto_connect: r.get::<_, i64>(4)? != 0,
            created_at: r.get(5)?,
        })
    }

    pub fn list_instances(&self) -> ApiResult<Vec<InstanceRow>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT id,webhook_url,webhook_secret,events,auto_connect,created_at FROM instances ORDER BY created_at",
        )?;
        let rows = st
            .query_map([], Self::map_instance)?
            .collect::<Result<_, _>>()?;
        Ok(rows)
    }

    pub fn get_instance(&self, id: &str) -> ApiResult<Option<InstanceRow>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT id,webhook_url,webhook_secret,events,auto_connect,created_at FROM instances WHERE id=?",
                [id],
                Self::map_instance,
            )
            .optional()?)
    }

    pub fn update_instance(&self, row: &InstanceRow) -> ApiResult<()> {
        self.conn().execute(
            "UPDATE instances SET webhook_url=?,webhook_secret=?,events=?,auto_connect=? WHERE id=?",
            params![row.webhook_url, row.webhook_secret, to_json(&row.events), row.auto_connect, row.id],
        )?;
        Ok(())
    }

    pub fn delete_instance(&self, id: &str) -> ApiResult<bool> {
        Ok(self
            .conn()
            .execute("DELETE FROM instances WHERE id=?", [id])?
            > 0)
    }

    // ---------- auditoria ----------

    pub fn audit(&self, actor: &str, action: &str, target: Option<&str>) {
        let _ = self.conn().execute(
            "INSERT INTO audit (ts,actor,action,target) VALUES (?,?,?,?)",
            params![now(), actor, action, target],
        );
    }

    pub fn recent_audit(&self, limit: u32) -> ApiResult<Vec<serde_json::Value>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT ts,actor,action,target FROM audit ORDER BY ts DESC, rowid DESC LIMIT ?",
        )?;
        let rows = st
            .query_map([limit], |r| {
                Ok(serde_json::json!({
                    "ts": r.get::<_, i64>(0)?,
                    "actor": r.get::<_, String>(1)?,
                    "action": r.get::<_, String>(2)?,
                    "target": r.get::<_, Option<String>>(3)?,
                }))
            })?
            .collect::<Result<_, _>>()?;
        Ok(rows)
    }
}

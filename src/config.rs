//! Configuração via variáveis de ambiente.

use std::path::PathBuf;

#[derive(Clone)]
pub struct Config {
    pub bind: String,
    pub data_dir: PathBuf,
    /// segredo HS256 dos JWT; se ausente é gerado e persistido em `<data>/jwt.key`
    pub jwt_secret: Vec<u8>,
    pub token_ttl_secs: u64,
    pub admin_ui: bool,
    pub bootstrap_client_id: Option<String>,
    pub bootstrap_client_secret: Option<String>,
    /// origens CORS permitidas (`PULSO_CORS_ORIGINS`, CSV; vazio ou `*` = permissivo)
    pub cors_origins: Vec<String>,
    /// permite URLs privadas/loopback em webhooks e download de mídia (dev/test)
    pub allow_private_urls: bool,
    /// formato JSON para logs (`PULSO_LOG_FORMAT=json`)
    pub log_json: bool,
    /// credenciais de API do Telegram — default do servidor para instâncias
    /// que não trazem as próprias (`PULSO_TG_API_ID` / `PULSO_TG_API_HASH`)
    pub tg_api_id: Option<i32>,
    pub tg_api_hash: Option<String>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("bind", &self.bind)
            .field("data_dir", &self.data_dir)
            .field("jwt_secret", &"<redacted>")
            .field("token_ttl_secs", &self.token_ttl_secs)
            .field("admin_ui", &self.admin_ui)
            .field("bootstrap_client_id", &self.bootstrap_client_id)
            .field(
                "bootstrap_client_secret",
                &self.bootstrap_client_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("cors_origins", &self.cors_origins)
            .field("allow_private_urls", &self.allow_private_urls)
            .field("log_json", &self.log_json)
            .field("tg_api_id", &self.tg_api_id)
            .field(
                "tg_api_hash",
                &self.tg_api_hash.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let data_dir = PathBuf::from(env("PULSO_DATA_DIR").unwrap_or_else(|| "./data".into()));
        std::fs::create_dir_all(data_dir.join("instances"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700));
            let _ = std::fs::set_permissions(
                data_dir.join("instances"),
                std::fs::Permissions::from_mode(0o700),
            );
        }
        let jwt_secret = match env("PULSO_JWT_SECRET") {
            Some(s) => {
                if s.len() < 32 {
                    anyhow::bail!(
                        "PULSO_JWT_SECRET deve ter pelo menos 32 bytes para segurança HS256"
                    );
                }
                s.into_bytes()
            }
            None => load_or_create_key(&data_dir.join("jwt.key"))?,
        };
        let bootstrap_client_id = env("PULSO_ADMIN_CLIENT_ID");
        let bootstrap_client_secret = env("PULSO_ADMIN_CLIENT_SECRET");
        if bootstrap_client_id.is_some() != bootstrap_client_secret.is_some() {
            anyhow::bail!(
                "PULSO_ADMIN_CLIENT_ID e PULSO_ADMIN_CLIENT_SECRET vêm juntos — defina ambos ou nenhum"
            );
        }
        let cors_origins = env("PULSO_CORS_ORIGINS")
            .map(|v| {
                v.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        Ok(Self {
            bind: env("PULSO_BIND").unwrap_or_else(|| "0.0.0.0:8080".into()),
            data_dir,
            jwt_secret,
            token_ttl_secs: env("PULSO_TOKEN_TTL_SECS")
                .and_then(|v| v.parse().ok())
                .unwrap_or(900),
            admin_ui: env("PULSO_ADMIN_UI").is_some_and(|v| v == "true" || v == "1"),
            bootstrap_client_id,
            bootstrap_client_secret,
            cors_origins,
            allow_private_urls: env("PULSO_ALLOW_PRIVATE_URLS")
                .is_some_and(|v| v == "true" || v == "1"),
            log_json: env("PULSO_LOG_FORMAT").is_some_and(|v| v.eq_ignore_ascii_case("json")),
            tg_api_id: env("PULSO_TG_API_ID").and_then(|v| v.parse().ok()),
            tg_api_hash: env("PULSO_TG_API_HASH"),
        })
    }
}

fn load_or_create_key(path: &std::path::Path) -> anyhow::Result<Vec<u8>> {
    if let Ok(k) = std::fs::read(path) {
        if k.len() >= 32 {
            return Ok(k);
        }
    }
    let mut key = vec![0u8; 48];
    getrandom::fill(&mut key).map_err(|e| anyhow::anyhow!("rng: {e}"))?;
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(&key)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(key)
}

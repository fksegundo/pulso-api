//! Configuração via variáveis de ambiente.

use std::path::PathBuf;

#[derive(Clone, Debug)]
pub struct Config {
    pub bind: String,
    pub data_dir: PathBuf,
    /// segredo HS256 dos JWT; se ausente é gerado e persistido em `<data>/jwt.key`
    pub jwt_secret: Vec<u8>,
    pub token_ttl_secs: u64,
    pub admin_ui: bool,
    pub bootstrap_client_id: Option<String>,
    pub bootstrap_client_secret: Option<String>,
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let data_dir = PathBuf::from(env("PULSO_DATA_DIR").unwrap_or_else(|| "./data".into()));
        std::fs::create_dir_all(data_dir.join("instances"))?;
        let jwt_secret = match env("PULSO_JWT_SECRET") {
            Some(s) => s.into_bytes(),
            None => load_or_create_key(&data_dir.join("jwt.key"))?,
        };
        let bootstrap_client_id = env("PULSO_ADMIN_CLIENT_ID");
        let bootstrap_client_secret = env("PULSO_ADMIN_CLIENT_SECRET");
        if bootstrap_client_id.is_some() != bootstrap_client_secret.is_some() {
            anyhow::bail!(
                "PULSO_ADMIN_CLIENT_ID e PULSO_ADMIN_CLIENT_SECRET vêm juntos — defina ambos ou nenhum"
            );
        }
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
    std::fs::write(path, &key)?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(key)
}

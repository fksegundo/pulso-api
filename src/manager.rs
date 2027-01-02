//! Gerenciador multi-conta: mapa id -> InstanceHandle, boot e shutdown.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use crate::db::{Db, InstanceRow};
use crate::error::{ApiError, ApiResult};
use crate::instance::{open_instance, InstanceHandle, InstanceState};

/// `[a-z0-9_-]{2,48}` — o id vira nome de diretório; validar evita
/// path traversal.
pub fn valid_instance_id(id: &str) -> bool {
    (2..=48).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

pub fn new_instance_id() -> ApiResult<String> {
    let mut b = [0u8; 6];
    getrandom::fill(&mut b).map_err(|e| ApiError::internal(format!("rng: {e}")))?;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!("i_{hex}"))
}

pub struct InstanceManager {
    pub data_dir: PathBuf,
    pub http: reqwest::Client,
    pub db: Arc<Db>,
    pub allow_private_urls: bool,
    /// credenciais telegram do servidor — fallback para instâncias sem as próprias
    pub tg_api_id: Option<i32>,
    pub tg_api_hash: Option<String>,
    /// barramento global SSE multi-instância
    pub events: tokio::sync::broadcast::Sender<serde_json::Value>,
    handles: RwLock<HashMap<String, Arc<InstanceHandle>>>,
}

impl InstanceManager {
    pub fn new(
        data_dir: PathBuf,
        db: Arc<Db>,
        allow_private_urls: bool,
        tg_api_id: Option<i32>,
        tg_api_hash: Option<String>,
    ) -> Self {
        let (events, _) = tokio::sync::broadcast::channel(1024);
        Self {
            data_dir,
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
            db,
            allow_private_urls,
            tg_api_id,
            tg_api_hash,
            events,
            handles: RwLock::new(HashMap::new()),
        }
    }

    pub fn state_counts(&self) -> (usize, usize, usize, usize, usize) {
        let map = self.handles.read().unwrap_or_else(|e| e.into_inner());
        let (mut disc, mut conn_ing, mut qr, mut conn, mut out) = (0, 0, 0, 0, 0);
        for h in map.values() {
            match h.state() {
                InstanceState::Disconnected => disc += 1,
                // fluxos de auth telegram contam como conectando — a instância
                // está a caminho da conexão, só esperando input do usuário
                InstanceState::Connecting
                | InstanceState::TgAwaitingPhone
                | InstanceState::TgAwaitingCode
                | InstanceState::TgAwaitingPassword => conn_ing += 1,
                InstanceState::Qr => qr += 1,
                InstanceState::Connected => conn += 1,
                InstanceState::LoggedOut => out += 1,
            }
        }
        (disc, conn_ing, qr, conn, out)
    }

    pub fn get(&self, id: &str) -> Option<Arc<InstanceHandle>> {
        self.handles
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .cloned()
    }

    /// Garante handle aberto para `row` (cria se ainda não existe),
    /// serializado por lock de escrita para evitar corrida no `flock`.
    pub fn ensure(&self, row: &InstanceRow) -> ApiResult<Arc<InstanceHandle>> {
        if let Some(h) = self.get(&row.id) {
            return Ok(h);
        }
        let mut map = self.handles.write().unwrap_or_else(|e| e.into_inner());
        if let Some(h) = map.get(&row.id) {
            return Ok(Arc::clone(h));
        }
        let handle = open_instance(
            &self.data_dir,
            row,
            self.http.clone(),
            Arc::clone(&self.db),
            self.allow_private_urls,
            self.tg_api_id,
            self.tg_api_hash.as_deref(),
            self.events.clone(),
        )?;
        map.insert(row.id.clone(), Arc::clone(&handle));
        Ok(handle)
    }

    /// Solta o handle (aborta tasks para quebrar o ciclo de Arc, fecha banco
    /// e solta o flock). Não apaga o diretório — isso é decisão da rota DELETE.
    pub fn drop_handle(&self, id: &str) {
        let removed = self
            .handles
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
        if let Some(h) = removed {
            h.shutdown_tasks();
        }
    }

    /// Sobe todas as instâncias com `auto_connect` e inicia a conexão.
    pub async fn boot(&self, db: &Db) {
        let rows = match db.list_instances() {
            Ok(r) => r,
            Err(e) => {
                tracing::error!("listar instâncias no boot: {e}");
                return;
            }
        };
        for row in rows {
            let handle = match self.ensure(&row) {
                Ok(h) => h,
                Err(e) => {
                    tracing::error!("instância {}: {e}", row.id);
                    continue;
                }
            };
            if row.auto_connect {
                handle
                    .wants_connection
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                let h = Arc::clone(&handle);
                tokio::spawn(async move {
                    if let Err(e) = h.backend.connect().await {
                        tracing::warn!("instância {}: connect no boot: {e}", h.id);
                    }
                });
            }
        }
    }

    /// Desconecta todas as instâncias (graceful shutdown do processo).
    pub async fn shutdown(&self) {
        let handles: Vec<_> = self
            .handles
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        for h in handles {
            h.wants_connection
                .store(false, std::sync::atomic::Ordering::Relaxed);
            h.backend.disconnect().await;
        }
    }

    /// Inicia a conexão em background e reflete o estado desejado.
    pub fn connect(&self, handle: &Arc<InstanceHandle>) {
        handle
            .wants_connection
            .store(true, std::sync::atomic::Ordering::Relaxed);
        // whatsapp sem credenciais vai direto para QR; telegram decide o
        // fluxo de auth depois do connect (awaiting_phone/qr/bot)
        let initial = match handle.platform {
            rz_hub::Platform::WhatsApp => {
                if handle.backend.as_whatsapp().is_some_and(|c| c.is_paired()) {
                    InstanceState::Connecting
                } else {
                    InstanceState::Qr
                }
            }
            rz_hub::Platform::Telegram => InstanceState::Connecting,
        };
        *handle.state.write().unwrap_or_else(|e| e.into_inner()) = initial;
        let h = Arc::clone(handle);
        tokio::spawn(async move {
            if let Err(e) = h.backend.connect().await {
                tracing::warn!("instância {}: connect: {e}", h.id);
                *h.state.write().unwrap_or_else(|e| e.into_inner()) = InstanceState::Disconnected;
            }
        });
    }

    pub async fn disconnect(&self, handle: &Arc<InstanceHandle>) {
        handle
            .wants_connection
            .store(false, std::sync::atomic::Ordering::Relaxed);
        handle.backend.disconnect().await;
        *handle.state.write().unwrap_or_else(|e| e.into_inner()) = InstanceState::Disconnected;
    }
}

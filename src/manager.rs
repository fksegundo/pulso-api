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
    handles: RwLock<HashMap<String, Arc<InstanceHandle>>>,
}

impl InstanceManager {
    pub fn new(data_dir: PathBuf) -> Self {
        Self {
            data_dir,
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
            handles: RwLock::new(HashMap::new()),
        }
    }

    pub fn get(&self, id: &str) -> Option<Arc<InstanceHandle>> {
        self.handles
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .cloned()
    }

    /// Garante handle aberto para `row` (cria se ainda não existe).
    pub fn ensure(&self, row: &InstanceRow) -> ApiResult<Arc<InstanceHandle>> {
        if let Some(h) = self.get(&row.id) {
            return Ok(h);
        }
        let handle = open_instance(&self.data_dir, row, self.http.clone())?;
        self.handles
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(row.id.clone(), Arc::clone(&handle));
        Ok(handle)
    }

    /// Solta o handle (mata tasks, fecha banco, solta o flock). Não apaga
    /// o diretório — isso é decisão da rota DELETE.
    pub fn drop_handle(&self, id: &str) {
        // o Drop do handle aborta as tasks e o do Store solta o flock
        self.handles
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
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
                    if let Err(e) = h.client.connect().await {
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
            h.client.disconnect().await;
        }
    }

    /// Inicia a conexão em background e reflete o estado desejado.
    pub fn connect(&self, handle: &Arc<InstanceHandle>) {
        handle
            .wants_connection
            .store(true, std::sync::atomic::Ordering::Relaxed);
        *handle.state.write().unwrap_or_else(|e| e.into_inner()) = if handle.client.is_paired() {
            InstanceState::Connecting
        } else {
            InstanceState::Qr
        };
        let h = Arc::clone(handle);
        tokio::spawn(async move {
            if let Err(e) = h.client.connect().await {
                tracing::warn!("instância {}: connect: {e}", h.id);
                *h.state.write().unwrap_or_else(|e| e.into_inner()) = InstanceState::Disconnected;
            }
        });
    }

    pub async fn disconnect(&self, handle: &Arc<InstanceHandle>) {
        handle
            .wants_connection
            .store(false, std::sync::atomic::Ordering::Relaxed);
        handle.client.disconnect().await;
        *handle.state.write().unwrap_or_else(|e| e.into_inner()) = InstanceState::Disconnected;
    }
}

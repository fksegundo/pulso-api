//! Handle de uma conta WhatsApp: Store travado + Client + fãs de eventos.

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use rz_client::{Client, Event};
use rz_store::Store;
use serde_json::Value;
use tokio::sync::{broadcast, mpsc};

use crate::db::{now, InstanceRow};
use crate::webhook::WebhookCfg;

/// Estado operacional exposto pela API.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InstanceState {
    Disconnected,
    Connecting,
    Qr,
    Connected,
    LoggedOut,
}

impl InstanceState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disconnected => "disconnected",
            Self::Connecting => "connecting",
            Self::Qr => "qr",
            Self::Connected => "connected",
            Self::LoggedOut => "logged_out",
        }
    }
}

pub struct InstanceHandle {
    pub id: String,
    pub dir: PathBuf,
    pub store: Arc<Store>,
    pub client: Client,
    pub state: RwLock<InstanceState>,
    /// último QR + quando chegou (refs expiram em ~20s no servidor)
    pub qr: RwLock<Option<(String, Instant)>>,
    /// fã SSE: cada evento já serializado com {event, instance, ts, ...}
    pub sse: broadcast::Sender<Value>,
    pub webhook: RwLock<WebhookCfg>,
    /// eventos filtrados prontos para o dispatcher de webhook
    pub webhook_tx: mpsc::Sender<Value>,
    /// true enquanto queremos estar conectados (desligado por disconnect/logout)
    pub wants_connection: AtomicBool,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl InstanceHandle {
    pub fn state(&self) -> InstanceState {
        *self.state.read().unwrap_or_else(|e| e.into_inner())
    }

    fn set_state(&self, s: InstanceState) {
        *self.state.write().unwrap_or_else(|e| e.into_inner()) = s;
    }

    pub fn set_webhook(&self, cfg: WebhookCfg) {
        *self.webhook.write().unwrap_or_else(|e| e.into_inner()) = cfg;
    }

    /// Aborta explicitamente as tasks internas para quebrar o ciclo de `Arc`
    /// e garantir liberação imediata do `Store` e do `flock`.
    pub fn shutdown_tasks(&self) {
        for t in self
            .tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            t.abort();
        }
    }
}

impl Drop for InstanceHandle {
    fn drop(&mut self) {
        self.shutdown_tasks();
    }
}

/// Consome eventos do cliente: atualiza estado/QR, republica no barramento
/// SSE e alimenta a fila de webhooks conforme o filtro configurado.
async fn consume_events(handle: Arc<InstanceHandle>) {
    let mut rx = handle.client.events();
    loop {
        match rx.recv().await {
            Ok(ev) => {
                match &ev {
                    Event::QrCode(code) => {
                        *handle.qr.write().unwrap_or_else(|e| e.into_inner()) =
                            Some((code.clone(), Instant::now()));
                        handle.set_state(InstanceState::Qr);
                    }
                    Event::PairSuccess { .. } | Event::Connected => {
                        *handle.qr.write().unwrap_or_else(|e| e.into_inner()) = None;
                        handle.set_state(InstanceState::Connected);
                    }
                    Event::Disconnected { .. } => {
                        *handle.qr.write().unwrap_or_else(|e| e.into_inner()) = None;
                        if handle.state() != InstanceState::LoggedOut {
                            handle.set_state(InstanceState::Disconnected);
                        }
                    }
                    Event::LoggedOut => {
                        *handle.qr.write().unwrap_or_else(|e| e.into_inner()) = None;
                        handle.set_state(InstanceState::LoggedOut);
                    }
                    _ => {}
                }
                let name = rz_control::events::event_name(&ev);
                let mut payload = rz_control::events::event_to_json(&ev);
                if let Some(obj) = payload.as_object_mut() {
                    obj.insert("instance".into(), Value::from(handle.id.as_str()));
                    obj.insert("ts".into(), Value::from(now()));
                }
                let _ = handle.sse.send(payload.clone());
                let wants = {
                    let cfg = handle.webhook.read().unwrap_or_else(|e| e.into_inner());
                    cfg.url.is_some()
                        && (cfg.events.is_empty() || cfg.events.iter().any(|e| e == name))
                };
                if wants && handle.webhook_tx.try_send(payload).is_err() {
                    tracing::warn!(
                        "instância {}: fila de webhook cheia, evento {name} descartado",
                        handle.id
                    );
                }
            }
            Err(broadcast::error::RecvError::Lagged(n)) => {
                tracing::warn!(
                    "instância {}: {n} eventos perdidos no consumidor",
                    handle.id
                );
            }
            Err(broadcast::error::RecvError::Closed) => return,
        }
        if Arc::strong_count(&handle) == 1 {
            return; // só a task segura o handle — ninguém mais observa
        }
    }
}

/// Abre uma instância: diretório próprio, `session.db` com flock e o
/// par (consumidor de eventos + dispatcher de webhooks) em tasks.
pub fn open_instance(
    data_dir: &std::path::Path,
    row: &InstanceRow,
    http: reqwest::Client,
    db: Arc<crate::db::Db>,
    allow_private_urls: bool,
) -> crate::error::ApiResult<Arc<InstanceHandle>> {
    use crate::error::ApiError;
    let dir = data_dir.join("instances").join(&row.id);
    std::fs::create_dir_all(dir.join("media")).map_err(|e| {
        tracing::error!("criar dir da instância {}: {e}", row.id);
        ApiError::internal("falha ao inicializar diretório da instância")
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::set_permissions(dir.join("media"), std::fs::Permissions::from_mode(0o700));
    }
    let store = Store::open_locked(&dir.join("session.db")).map_err(|e| match e {
        rz_store::StoreError::Locked(p) => {
            tracing::warn!("sessão {} já travada em {p:?}", row.id);
            ApiError::conflict("sessão já em uso por outro processo")
        }
        other => {
            tracing::error!("abrir session.db da instância {}: {other}", row.id);
            ApiError::internal("falha ao abrir armazenamento da instância")
        }
    })?;
    let store = Arc::new(store);
    let client = Client::new(Arc::clone(&store)).map_err(|e| {
        tracing::error!("criar cliente da instância {}: {e}", row.id);
        ApiError::internal("falha ao inicializar cliente WhatsApp")
    })?;
    let (sse, _) = broadcast::channel(512);
    let (webhook_tx, webhook_rx) = mpsc::channel(256);
    let handle = Arc::new(InstanceHandle {
        id: row.id.clone(),
        dir,
        store,
        client,
        state: RwLock::new(InstanceState::Disconnected),
        qr: RwLock::new(None),
        sse,
        webhook: RwLock::new(WebhookCfg {
            url: row.webhook_url.clone(),
            secret: row.webhook_secret.clone(),
            events: row.events.clone(),
        }),
        webhook_tx,
        wants_connection: AtomicBool::new(false),
        tasks: Mutex::new(Vec::new()),
    });
    let t1 = tokio::spawn(consume_events(Arc::clone(&handle)));
    let t2 = tokio::spawn(crate::webhook::dispatch_loop(
        Arc::clone(&handle),
        webhook_rx,
        http,
        db,
        allow_private_urls,
    ));
    *handle.tasks.lock().unwrap_or_else(|e| e.into_inner()) = vec![t1, t2];
    Ok(handle)
}

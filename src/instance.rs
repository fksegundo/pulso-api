//! Handle de uma instância: backend unificado (WhatsApp ou Telegram) +
//! estado, QR, fãs de eventos SSE/webhook.

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use rz_hub::{AccountBackend, Platform};
use rz_store::Store;
use serde_json::Value;
use tokio::sync::{broadcast, mpsc};

use crate::db::{now, InstanceRow};
use crate::webhook::WebhookCfg;

/// Estado operacional exposto pela API — superset dos estados das duas
/// plataformas; os `tg_awaiting_*` só aparecem em instâncias Telegram.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InstanceState {
    Disconnected,
    Connecting,
    Qr,
    TgAwaitingPhone,
    TgAwaitingCode,
    TgAwaitingPassword,
    Connected,
    LoggedOut,
}

impl InstanceState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disconnected => "disconnected",
            Self::Connecting => "connecting",
            Self::Qr => "qr",
            Self::TgAwaitingPhone => "tg_awaiting_phone",
            Self::TgAwaitingCode => "tg_awaiting_code",
            Self::TgAwaitingPassword => "tg_awaiting_password",
            Self::Connected => "connected",
            Self::LoggedOut => "logged_out",
        }
    }
}

pub struct InstanceHandle {
    pub id: String,
    pub platform: Platform,
    pub label: Option<String>,
    pub dir: PathBuf,
    pub store: Arc<Store>,
    pub backend: AccountBackend,
    pub state: RwLock<InstanceState>,
    /// último QR + quando chegou (refs expiram rápido nos dois protocolos)
    pub qr: RwLock<Option<(String, Instant)>>,
    /// fã SSE: cada evento já serializado com {event, instance, platform, ts, ...}
    pub sse: broadcast::Sender<Value>,
    /// barramento global multi-instância (alimenta GET /events)
    pub global_sse: broadcast::Sender<Value>,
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

/// Consome eventos do backend: atualiza estado/QR, republica no barramento
/// SSE e alimenta a fila de webhooks conforme o filtro configurado.
/// A tradução plataforma→unificado usa os mesmos helpers do hub — o formato
/// do stream é idêntico ao do desktop/CLI.
async fn consume_events(handle: Arc<InstanceHandle>) {
    let platform = handle.platform;
    let account = handle.id.clone();
    match platform {
        Platform::WhatsApp => {
            let Some(mut rx) = handle.backend.wa_events() else {
                return;
            };
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        match &ev {
                            rz_client::Event::QrCode(code) => {
                                *handle.qr.write().unwrap_or_else(|e| e.into_inner()) =
                                    Some((code.clone(), Instant::now()));
                                handle.set_state(InstanceState::Qr);
                            }
                            rz_client::Event::PairSuccess { .. } | rz_client::Event::Connected => {
                                *handle.qr.write().unwrap_or_else(|e| e.into_inner()) = None;
                                handle.set_state(InstanceState::Connected);
                                let ev_state = rz_hub::AccountEvent::StateChanged {
                                    account: account.clone(),
                                    platform,
                                    state: rz_hub::AccountState::Connected,
                                };
                                if !publish(&handle, Some(ev_state)) {
                                    return;
                                }
                            }
                            rz_client::Event::Disconnected { .. } => {
                                *handle.qr.write().unwrap_or_else(|e| e.into_inner()) = None;
                                if handle.state() != InstanceState::LoggedOut {
                                    handle.set_state(InstanceState::Disconnected);
                                    let ev_state = rz_hub::AccountEvent::StateChanged {
                                        account: account.clone(),
                                        platform,
                                        state: rz_hub::AccountState::Disconnected,
                                    };
                                    if !publish(&handle, Some(ev_state)) {
                                        return;
                                    }
                                }
                            }
                            rz_client::Event::LoggedOut => {
                                *handle.qr.write().unwrap_or_else(|e| e.into_inner()) = None;
                                handle.set_state(InstanceState::LoggedOut);
                            }
                            _ => {}
                        }
                        if !publish(&handle, rz_hub::translate_wa_event(&account, platform, ev)) {
                            return;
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
                    return;
                }
            }
        }
        Platform::Telegram => {
            let Some(mut rx) = handle.backend.tg_events() else {
                return;
            };
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        match &ev {
                            rz_telegram::TgEvent::QrToken(token) => {
                                let url = format!("tg://login?token={token}");
                                *handle.qr.write().unwrap_or_else(|e| e.into_inner()) =
                                    Some((url, Instant::now()));
                            }
                            rz_telegram::TgEvent::StateChanged(st) => {
                                use rz_telegram::TgState as S;
                                let (mapped, hub_ev) = match st {
                                    S::Connecting => (
                                        Some(InstanceState::Connecting),
                                        Some(rz_hub::AccountEvent::StateChanged {
                                            account: account.clone(),
                                            platform,
                                            state: rz_hub::AccountState::Connecting,
                                        }),
                                    ),
                                    S::Disconnected => (
                                        Some(InstanceState::Disconnected),
                                        Some(rz_hub::AccountEvent::StateChanged {
                                            account: account.clone(),
                                            platform,
                                            state: rz_hub::AccountState::Disconnected,
                                        }),
                                    ),
                                    S::AwaitingPhone => (
                                        Some(InstanceState::TgAwaitingPhone),
                                        Some(rz_hub::AccountEvent::TgAuthState {
                                            account: account.clone(),
                                            state: rz_hub::AccountState::TgAwaitingPhone,
                                        }),
                                    ),
                                    S::AwaitingCode { phone, code_type } => (
                                        Some(InstanceState::TgAwaitingCode),
                                        Some(rz_hub::AccountEvent::TgAuthState {
                                            account: account.clone(),
                                            state: rz_hub::AccountState::TgAwaitingCode {
                                                phone: phone.clone(),
                                                code_type: code_type.clone(),
                                            },
                                        }),
                                    ),
                                    S::AwaitingPassword { hint } => (
                                        Some(InstanceState::TgAwaitingPassword),
                                        Some(rz_hub::AccountEvent::TgAuthState {
                                            account: account.clone(),
                                            state: rz_hub::AccountState::TgAwaitingPassword {
                                                hint: hint.clone(),
                                            },
                                        }),
                                    ),
                                    S::AwaitingQrScan => (
                                        Some(InstanceState::Qr),
                                        Some(rz_hub::AccountEvent::TgAuthState {
                                            account: account.clone(),
                                            state: rz_hub::AccountState::TgAwaitingQrScan,
                                        }),
                                    ),
                                    S::Connected => {
                                        *handle.qr.write().unwrap_or_else(|e| e.into_inner()) =
                                            None;
                                        (
                                            Some(InstanceState::Connected),
                                            Some(rz_hub::AccountEvent::StateChanged {
                                                account: account.clone(),
                                                platform,
                                                state: rz_hub::AccountState::Connected,
                                            }),
                                        )
                                    }
                                    S::LoggedOut => {
                                        *handle.qr.write().unwrap_or_else(|e| e.into_inner()) =
                                            None;
                                        // Evita duplicar LoggedOut quando TgEvent::LoggedOut também é emitido
                                        (Some(InstanceState::LoggedOut), None)
                                    }
                                };
                                if let Some(m) = mapped {
                                    handle.set_state(m);
                                }
                                if let Some(ev_st) = hub_ev {
                                    if !publish(&handle, Some(ev_st)) {
                                        return;
                                    }
                                }
                            }
                            rz_telegram::TgEvent::Authorized { .. } => {
                                *handle.qr.write().unwrap_or_else(|e| e.into_inner()) = None;
                                handle.set_state(InstanceState::Connected);
                                let ev_st = rz_hub::AccountEvent::StateChanged {
                                    account: account.clone(),
                                    platform,
                                    state: rz_hub::AccountState::Connected,
                                };
                                if !publish(&handle, Some(ev_st)) {
                                    return;
                                }
                            }
                            rz_telegram::TgEvent::LoggedOut => {
                                *handle.qr.write().unwrap_or_else(|e| e.into_inner()) = None;
                                handle.set_state(InstanceState::LoggedOut);
                            }
                            _ => {}
                        }
                        if !publish(&handle, rz_hub::translate_tg_event(&account, platform, ev)) {
                            return;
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
                    return;
                }
            }
        }
    }
}

/// Publica o evento traduzido no SSE e na fila de webhook.
/// `false` = ninguém mais observa o handle, encerrar a task.
fn publish(handle: &Arc<InstanceHandle>, translated: Option<rz_hub::AccountEvent>) -> bool {
    let Some(ev) = translated else {
        return Arc::strong_count(handle) != 1;
    };
    let name = rz_control::events::event_name(&ev);
    let mut payload = rz_control::events::event_to_json(&ev);
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("instance".into(), Value::from(handle.id.as_str()));
        obj.insert("platform".into(), Value::from(handle.platform.as_str()));
        obj.insert("ts".into(), Value::from(now()));
    }
    let _ = handle.sse.send(payload.clone());
    let _ = handle.global_sse.send(payload.clone());
    let wants = {
        let cfg = handle.webhook.read().unwrap_or_else(|e| e.into_inner());
        cfg.url.is_some() && (cfg.events.is_empty() || cfg.events.iter().any(|e| e == name))
    };
    if wants && handle.webhook_tx.try_send(payload).is_err() {
        tracing::warn!(
            "instância {}: fila de webhook cheia, evento {name} descartado",
            handle.id
        );
    }
    Arc::strong_count(handle) != 1
}

/// Abre uma instância: diretório próprio, `session.db` com flock e o
/// backend da plataforma correspondente.
#[allow(clippy::too_many_arguments)]
pub fn open_instance(
    data_dir: &std::path::Path,
    row: &InstanceRow,
    http: reqwest::Client,
    db: Arc<crate::db::Db>,
    allow_private_urls: bool,
    server_tg_api_id: Option<i32>,
    server_tg_api_hash: Option<&str>,
    global_sse: broadcast::Sender<Value>,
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
    let media_dir = dir.join("media");
    let platform: Platform = row.platform.parse().map_err(|e: rz_hub::HubError| {
        tracing::error!("plataforma inválida na instância {}: {e}", row.id);
        ApiError::internal("plataforma inválida no registro da instância")
    })?;
    let backend = match platform {
        Platform::WhatsApp => AccountBackend::WhatsApp(
            rz_client::Client::new(Arc::clone(&store), media_dir).map_err(|e| {
                tracing::error!("criar cliente whatsapp da instância {}: {e}", row.id);
                ApiError::internal("falha ao inicializar cliente WhatsApp")
            })?,
        ),
        Platform::Telegram => {
            // credenciais por instância têm precedência sobre as do servidor
            let api_id = row.tg_api_id.or(server_tg_api_id).ok_or_else(|| {
                ApiError::bad_request("instância telegram sem api_id — informe na criação ou configure PULSO_TG_API_ID")
            })?;
            let api_hash = row
                .tg_api_hash
                .clone()
                .or_else(|| server_tg_api_hash.map(str::to_string))
                .ok_or_else(|| {
                    ApiError::bad_request("instância telegram sem api_hash — informe na criação ou configure PULSO_TG_API_HASH")
                })?;
            AccountBackend::Telegram(
                rz_telegram::TgClient::new(Arc::clone(&store), media_dir, api_id, api_hash)
                    .map_err(|e| {
                        tracing::error!("criar cliente telegram da instância {}: {e}", row.id);
                        ApiError::internal("falha ao inicializar cliente Telegram")
                    })?,
            )
        }
    };
    let (sse, _) = broadcast::channel(512);
    let (webhook_tx, webhook_rx) = mpsc::channel(256);
    let handle = Arc::new(InstanceHandle {
        id: row.id.clone(),
        platform,
        label: row.label.clone(),
        dir,
        store,
        backend,
        state: RwLock::new(InstanceState::Disconnected),
        qr: RwLock::new(None),
        sse,
        global_sse,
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

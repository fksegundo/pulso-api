//! Dispatcher de webhooks: POST assíncrono com retry/backoff exponencial.
//!
//! Assinatura `X-Pulso-Signature-256: sha256=<hmac>` calculada sobre
//! `"{timestamp}.{body}"` quando `webhook_secret` está configurado.

use std::sync::Arc;

use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;
use tokio::sync::mpsc;

use crate::db::now;
use crate::instance::InstanceHandle;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Debug, Default)]
pub struct WebhookCfg {
    pub url: Option<String>,
    pub secret: Option<String>,
    /// filtro por nome de evento; vazio = todos
    pub events: Vec<String>,
}

/// Assina `"{ts}.{body}"` com HMAC-SHA256 — formato compatível com o
/// padrão de webhooks do GitHub (`sha256=<hex>`).
pub fn sign(secret: &str, ts: i64, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .unwrap_or_else(|_| unreachable!("hmac aceita chave de qualquer tamanho"));
    mac.update(ts.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    let out = mac.finalize().into_bytes();
    out.iter().map(|b| format!("{b:02x}")).collect()
}

/// Uma tentativa de entrega. Devolve o status HTTP em sucesso de transporte.
pub async fn deliver_once(
    http: &reqwest::Client,
    url: &str,
    secret: Option<&str>,
    payload: &Value,
) -> Result<reqwest::StatusCode, reqwest::Error> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let ts = now();
    let mut req = http
        .post(url)
        .header("Content-Type", "application/json")
        .header("User-Agent", "pulso-api/0.1")
        .header("X-Pulso-Timestamp", ts.to_string())
        .body(body.clone());
    if let Some(secret) = secret {
        req = req.header(
            "X-Pulso-Signature-256",
            format!("sha256={}", sign(secret, ts, &body)),
        );
    }
    let resp = req.send().await?;
    Ok(resp.status())
}

/// Loop do dispatcher de uma instância. Retenta até 5 vezes com backoff
/// exponencial (1s, 2s, 4s, 8s, 16s) em erro de transporte ou 5xx;
/// 4xx é definitivo e não retenta (provável configuração errada).
pub async fn dispatch_loop(
    handle: Arc<InstanceHandle>,
    mut rx: mpsc::UnboundedReceiver<Value>,
    http: reqwest::Client,
) {
    while let Some(payload) = rx.recv().await {
        let (url, secret) = {
            let cfg = handle.webhook.read().unwrap_or_else(|e| e.into_inner());
            (cfg.url.clone(), cfg.secret.clone())
        };
        let Some(url) = url else { continue };
        let event = payload
            .get("event")
            .and_then(Value::as_str)
            .unwrap_or("?")
            .to_string();
        let mut delay = 1u64;
        for attempt in 1..=5u32 {
            match deliver_once(&http, &url, secret.as_deref(), &payload).await {
                Ok(status) if status.is_success() => break,
                Ok(status) if status.is_client_error() => {
                    tracing::warn!(
                        "webhook {} -> {url}: {status} (definitivo, sem retry)",
                        handle.id
                    );
                    break;
                }
                Ok(status) => {
                    tracing::warn!(
                        "webhook {} -> {url}: {status} (tentativa {attempt}/5)",
                        handle.id
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        "webhook {} -> {url}: {e} (tentativa {attempt}/5)",
                        handle.id
                    );
                }
            }
            if attempt < 5 {
                tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
                delay *= 2;
            }
        }
        tracing::debug!("webhook {}: evento {event} processado", handle.id);
    }
}

//! Dispatcher de webhooks: POST assíncrono com retry/backoff exponencial e
//! validação anti-SSRF para URLs de saída.
//!
//! Assinatura `X-Pulso-Signature-256: sha256=<hmac>` calculada sobre
//! `"{timestamp}.{body}"` quando `webhook_secret` está configurado.

use std::net::IpAddr;
use std::sync::Arc;

use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;
use tokio::sync::{mpsc, Semaphore};

use crate::db::now;
use crate::error::{ApiError, ApiResult};
use crate::instance::InstanceHandle;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Default)]
pub struct WebhookCfg {
    pub url: Option<String>,
    pub secret: Option<String>,
    /// filtro por nome de evento; vazio = todos
    pub events: Vec<String>,
}

impl std::fmt::Debug for WebhookCfg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookCfg")
            .field("url", &self.url)
            .field("secret", &self.secret.as_ref().map(|_| "<redacted>"))
            .field("events", &self.events)
            .finish()
    }
}

fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_multicast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_disallowed_ip(IpAddr::V4(v4));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Valida esquema e destino de URLs externas (webhooks / download de mídia),
/// bloqueando loopback, RFC1918 e link-local/metadata cloud salvo quando
/// `allow_private` está habilitado.
pub async fn validate_outbound_url(raw: &str, allow_private: bool) -> ApiResult<url::Url> {
    let parsed = url::Url::parse(raw).map_err(|_| ApiError::bad_request("URL inválida"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ApiError::bad_request("url deve ser http(s)"));
    }
    let Some(host) = parsed.host_str() else {
        return Err(ApiError::bad_request("url sem host"));
    };
    if allow_private {
        return Ok(parsed);
    }
    let host_lower = host.to_ascii_lowercase();
    if host_lower == "localhost" || host_lower.ends_with(".localhost") {
        return Err(ApiError::bad_request(
            "URLs locais/privadas não são permitidas",
        ));
    }
    let port = parsed.port_or_known_default().unwrap_or(80);
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        if is_disallowed_ip(ip) {
            return Err(ApiError::bad_request(
                "URLs locais/privadas não são permitidas",
            ));
        }
        return Ok(parsed);
    }
    let addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| ApiError::bad_request("não foi possível resolver host da URL"))?;
    let mut resolved_any = false;
    for addr in addrs {
        resolved_any = true;
        if is_disallowed_ip(addr.ip()) {
            return Err(ApiError::bad_request(
                "URLs locais/privadas não são permitidas",
            ));
        }
    }
    if !resolved_any {
        return Err(ApiError::bad_request("host da URL sem endereços"));
    }
    Ok(parsed)
}

/// Validação síncrona de formato para campos de configuração (`http`/`https` + host).
pub fn validate_url_syntax(raw: &str, allow_private: bool) -> ApiResult<()> {
    let parsed = url::Url::parse(raw).map_err(|_| ApiError::bad_request("URL inválida"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ApiError::bad_request("webhook_url deve ser http(s)"));
    }
    let Some(host) = parsed.host_str() else {
        return Err(ApiError::bad_request("webhook_url sem host"));
    };
    if !allow_private {
        let lower = host.to_ascii_lowercase();
        if lower == "localhost" || lower.ends_with(".localhost") {
            return Err(ApiError::bad_request(
                "URLs locais/privadas não são permitidas",
            ));
        }
        if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
            if is_disallowed_ip(ip) {
                return Err(ApiError::bad_request(
                    "URLs locais/privadas não são permitidas",
                ));
            }
        }
    }
    Ok(())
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

/// Loop do dispatcher de uma instância. Concorrência limitada por semáforo
/// (evita head-of-line blocking) com retry exponencial (1s, 2s, 4s, 8s, 16s)
/// e registro de cada entrega/falha na tabela `webhook_deliveries`.
pub async fn dispatch_loop(
    handle: Arc<InstanceHandle>,
    mut rx: mpsc::Receiver<Value>,
    http: reqwest::Client,
    db: Arc<crate::db::Db>,
    allow_private_urls: bool,
) {
    let sem = Arc::new(Semaphore::new(4));
    while let Some(payload) = rx.recv().await {
        let (url, secret) = {
            let cfg = handle.webhook.read().unwrap_or_else(|e| e.into_inner());
            (cfg.url.clone(), cfg.secret.clone())
        };
        let Some(url) = url else { continue };
        let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
            break;
        };
        let http = http.clone();
        let db = Arc::clone(&db);
        let inst_id = handle.id.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let event = payload
                .get("event")
                .and_then(Value::as_str)
                .unwrap_or("?")
                .to_string();
            let payload_str = payload.to_string();
            if let Err(e) = validate_outbound_url(&url, allow_private_urls).await {
                tracing::warn!("webhook {inst_id}: destino bloqueado ({e})");
                db.record_webhook_delivery(
                    &inst_id,
                    &event,
                    &url,
                    &payload_str,
                    None,
                    0,
                    false,
                    Some("destino bloqueado por política anti-SSRF"),
                );
                return;
            }
            let mut delay = 1u64;
            let mut final_status: Option<u16> = None;
            let mut final_err: Option<String> = None;
            let mut delivered = false;
            let mut attempts = 0u32;
            for attempt in 1..=5u32 {
                attempts = attempt;
                match deliver_once(&http, &url, secret.as_deref(), &payload).await {
                    Ok(status) if status.is_success() => {
                        final_status = Some(status.as_u16());
                        final_err = None;
                        delivered = true;
                        break;
                    }
                    Ok(status) if status.is_client_error() => {
                        final_status = Some(status.as_u16());
                        final_err = Some(format!("HTTP {}", status.as_u16()));
                        tracing::warn!(
                            "webhook {inst_id} -> {url}: {status} (definitivo, sem retry)"
                        );
                        break;
                    }
                    Ok(status) => {
                        final_status = Some(status.as_u16());
                        final_err = Some(format!("HTTP {}", status.as_u16()));
                        tracing::warn!(
                            "webhook {inst_id} -> {url}: {status} (tentativa {attempt}/5)"
                        );
                    }
                    Err(e) => {
                        final_err = Some("erro de transporte".into());
                        tracing::warn!("webhook {inst_id} -> {url}: {e} (tentativa {attempt}/5)");
                    }
                }
                if attempt < 5 {
                    tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
                    delay *= 2;
                }
            }
            db.record_webhook_delivery(
                &inst_id,
                &event,
                &url,
                &payload_str,
                final_status,
                attempts,
                delivered,
                final_err.as_deref(),
            );
            tracing::debug!("webhook {inst_id}: evento {event} processado");
        });
    }
}

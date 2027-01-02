//! Estado compartilhado e montagem do roteador.

use std::sync::Arc;

use axum::extract::DefaultBodyLimit;
use axum::routing::{get, patch, post};
use axum::Router;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::trace::TraceLayer;

use crate::config::Config;
use crate::db::Db;
use crate::error::{ApiError, ApiResult};
use crate::instance::InstanceHandle;
use crate::manager::InstanceManager;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub db: Arc<Db>,
    pub manager: Arc<InstanceManager>,
    pub throttle: Arc<crate::auth::TokenThrottle>,
    pub argon_sem: Arc<tokio::sync::Semaphore>,
}

impl AppState {
    pub fn new(config: Config, db: Db) -> Self {
        let db = Arc::new(db);
        let manager = InstanceManager::new(
            config.data_dir.clone(),
            Arc::clone(&db),
            config.allow_private_urls,
            config.tg_api_id,
            config.tg_api_hash.clone(),
        );
        Self {
            config: Arc::new(config),
            db,
            manager: Arc::new(manager),
            throttle: Arc::new(crate::auth::TokenThrottle::default()),
            argon_sem: Arc::new(tokio::sync::Semaphore::new(4)),
        }
    }

    /// Resolve a instância para rotas `{id}`: valida id, checa o grant e
    /// garante o handle aberto (linha existe no banco de controle).
    pub fn instance(&self, auth: &crate::auth::Auth, id: &str) -> ApiResult<Arc<InstanceHandle>> {
        use crate::manager::valid_instance_id;
        if !valid_instance_id(id) {
            return Err(ApiError::bad_request("id de instância inválido"));
        }
        auth.require_instance(id)?;
        let row = self
            .db
            .get_instance(id)?
            .ok_or_else(|| ApiError::not_found(format!("instância '{id}' não existe")))?;
        self.manager.ensure(&row)
    }
}

/// Headers de segurança em todas as respostas — a API não é para ser
/// emoldurada nem sniffada, e o painel carrega tudo same-origin.
async fn security_headers(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let is_ui = req.uri().path().starts_with("/ui");
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(
        "x-content-type-options",
        axum::http::HeaderValue::from_static("nosniff"),
    );
    h.insert(
        "x-frame-options",
        axum::http::HeaderValue::from_static("DENY"),
    );
    h.insert(
        "referrer-policy",
        axum::http::HeaderValue::from_static("no-referrer"),
    );
    if is_ui {
        h.insert(
            "content-security-policy",
            axum::http::HeaderValue::from_static(
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'",
            ),
        );
    }
    resp
}

fn build_cors(origins: &[String]) -> CorsLayer {
    if origins.is_empty() || origins.iter().any(|o| o == "*") {
        return CorsLayer::permissive();
    }
    let parsed: Vec<axum::http::HeaderValue> = origins
        .iter()
        .filter_map(|o| axum::http::HeaderValue::from_str(o).ok())
        .collect();
    if parsed.is_empty() {
        return CorsLayer::permissive();
    }
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(parsed))
        .allow_methods(tower_http::cors::Any)
        .allow_headers(tower_http::cors::Any)
}

pub fn build_router(state: AppState) -> Router {
    use crate::{auth::routes as a, routes::*};
    let app = Router::new()
        // auth
        .route("/oauth/token", post(a::token))
        // admin
        .route(
            "/admin/clients",
            post(a::create_client).get(a::list_clients),
        )
        .route(
            "/admin/clients/{id}",
            patch(a::update_client).delete(a::revoke_client),
        )
        .route(
            "/admin/api-keys",
            post(a::create_api_key).get(a::list_api_keys),
        )
        .route(
            "/admin/api-keys/{id}",
            patch(a::update_api_key).delete(a::revoke_api_key),
        )
        .route("/admin/audit", get(a::audit))
        // instâncias e visões unificadas multi-conta / multi-provider
        .route("/chats", get(chats::list_all))
        .route("/messages/search", get(chats::search_all))
        .route("/events", get(events::sse_all))
        .route("/instances", post(instances::create).get(instances::list))
        .route(
            "/instances/{id}",
            get(instances::get_one)
                .patch(instances::update)
                .delete(instances::remove),
        )
        .route("/instances/{id}/qr", get(instances::qr))
        .route("/instances/{id}/connect", post(instances::connect))
        .route("/instances/{id}/disconnect", post(instances::disconnect))
        .route("/instances/{id}/logout", post(instances::logout))
        .route("/instances/{id}/auth/qr", post(instances::tg_auth_qr))
        .route("/instances/{id}/auth/phone", post(instances::tg_auth_phone))
        .route("/instances/{id}/auth/code", post(instances::tg_auth_code))
        .route(
            "/instances/{id}/auth/password",
            post(instances::tg_auth_password),
        )
        .route("/instances/{id}/auth/bot", post(instances::tg_auth_bot))
        // mensagens
        .route("/instances/{id}/messages/text", post(messages::send_text))
        .route(
            "/instances/{id}/messages/media",
            post(messages::send_media).layer(DefaultBodyLimit::max(90 * 1024 * 1024)),
        )
        .route("/instances/{id}/messages/react", post(messages::react))
        .route("/instances/{id}/messages/edit", post(messages::edit))
        .route("/instances/{id}/messages/revoke", post(messages::revoke))
        .route("/instances/{id}/messages/forward", post(messages::forward))
        .route(
            "/instances/{id}/messages/contact",
            post(messages::send_contact),
        )
        .route(
            "/instances/{id}/messages/gif",
            post(messages::send_gif).layer(DefaultBodyLimit::max(90 * 1024 * 1024)),
        )
        .route(
            "/instances/{id}/status/text",
            post(messages::post_text_status),
        )
        .route(
            "/instances/{id}/status/image",
            post(messages::post_image_status).layer(DefaultBodyLimit::max(90 * 1024 * 1024)),
        )
        .route("/instances/{id}/messages/search", get(chats::search))
        .route(
            "/instances/{id}/messages/{msg_id}/media",
            get(chats::download_media),
        )
        // chats
        .route("/instances/{id}/chats", get(chats::list))
        .route("/instances/{id}/chats/{jid}/messages", get(chats::messages))
        .route(
            "/instances/{id}/chats/{jid}/backfill",
            post(chats::backfill),
        )
        .route("/instances/{id}/chats/{jid}/read", post(chats::mark_read))
        .route("/instances/{id}/chats/{jid}/typing", post(chats::typing))
        .route("/instances/{id}/chats/{jid}/pin", patch(chats::set_pin))
        .route("/instances/{id}/chats/{jid}/mute", patch(chats::set_mute))
        .route("/instances/{id}/chats/{jid}/media", get(chats::chat_media))
        // contatos
        .route(
            "/instances/{id}/contacts/check",
            post(contacts::check_numbers),
        )
        .route(
            "/instances/{id}/contacts/{jid}/avatar",
            get(contacts::avatar),
        )
        .route(
            "/instances/{id}/contacts/{jid}/presence",
            post(contacts::subscribe_presence),
        )
        // grupos
        .route("/instances/{id}/groups", post(groups::create))
        .route("/instances/{id}/groups/{jid}/members", get(groups::members))
        .route(
            "/instances/{id}/groups/{jid}/subject",
            patch(groups::subject),
        )
        .route(
            "/instances/{id}/groups/{jid}/participants",
            post(groups::participants),
        )
        .route(
            "/instances/{id}/groups/{jid}/invite",
            get(groups::invite_code),
        )
        .route(
            "/instances/{id}/groups/{jid}/invite/revoke",
            post(groups::revoke_invite),
        )
        .route("/instances/{id}/groups/{jid}/leave", post(groups::leave))
        .route(
            "/instances/{id}/groups/{jid}/description",
            patch(groups::description),
        )
        // eventos
        .route("/instances/{id}/events", get(events::sse))
        .route("/instances/{id}/webhook/test", post(events::webhook_test))
        .route(
            "/instances/{id}/webhook/deliveries",
            get(events::webhook_deliveries),
        )
        .route(
            "/instances/{id}/webhook/deliveries/{delivery_id}/retry",
            post(events::webhook_retry),
        )
        // openapi + docs
        .route(
            "/openapi.json",
            get(|| async { axum::Json(crate::openapi::doc_json()) }),
        )
        .route(
            "/docs",
            get(|| async { axum::response::Html(include_str!("../ui/docs.html")) }),
        )
        // saúde e observabilidade
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics));

    #[cfg(feature = "admin-ui")]
    let app = if state.config.admin_ui {
        app.route(
            "/ui",
            get(|| async { axum::response::Html(include_str!("../ui/index.html")) }),
        )
        .route(
            "/ui/",
            get(|| async { axum::response::Redirect::to("/ui") }),
        )
        .route(
            "/ui/onest-latin.woff2",
            get(|| async {
                (
                    [(axum::http::header::CONTENT_TYPE, "font/woff2")],
                    include_bytes!("../ui/onest-latin.woff2").as_slice(),
                )
            }),
        )
        .route(
            "/ui/pulso-icon.svg",
            get(|| async {
                (
                    [(axum::http::header::CONTENT_TYPE, "image/svg+xml")],
                    include_str!("../ui/pulso-icon.svg"),
                )
            }),
        )
    } else {
        app
    };

    let cors = build_cors(&state.config.cors_origins);
    app.layer(axum::middleware::from_fn(security_headers))
        .layer(TraceLayer::new_for_http())
        .layer(cors)
        .with_state(state)
}

async fn readyz(
    axum::extract::State(state): axum::extract::State<AppState>,
) -> ApiResult<axum::Json<serde_json::Value>> {
    state.db.ping()?;
    Ok(axum::Json(serde_json::json!({"ready": true})))
}

async fn metrics(
    axum::extract::State(state): axum::extract::State<AppState>,
    auth: crate::auth::Auth,
) -> ApiResult<([(axum::http::header::HeaderName, &'static str); 1], String)> {
    auth.require("admin")?;
    let (disc, conn_ing, qr, conn, out) = state.manager.state_counts();
    let (wh_ok, wh_fail) = state.db.webhook_delivery_counts();
    let body = format!(
        "# HELP pulso_instances_state Active instances by state\n\
# TYPE pulso_instances_state gauge\n\
pulso_instances_state{{state=\"disconnected\"}} {disc}\n\
pulso_instances_state{{state=\"connecting\"}} {conn_ing}\n\
pulso_instances_state{{state=\"qr\"}} {qr}\n\
pulso_instances_state{{state=\"connected\"}} {conn}\n\
pulso_instances_state{{state=\"logged_out\"}} {out}\n\
# HELP pulso_webhook_deliveries_total Persisted webhook delivery outcomes\n\
# TYPE pulso_webhook_deliveries_total counter\n\
pulso_webhook_deliveries_total{{outcome=\"delivered\"}} {wh_ok}\n\
pulso_webhook_deliveries_total{{outcome=\"failed\"}} {wh_fail}\n"
    );
    Ok((
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    ))
}

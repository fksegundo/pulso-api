//! Estado compartilhado e montagem do roteador.

use std::sync::Arc;

use axum::routing::{delete, get, patch, post};
use axum::Router;
use tower_http::cors::CorsLayer;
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
}

impl AppState {
    pub fn new(config: Config, db: Db) -> Self {
        let manager = InstanceManager::new(config.data_dir.clone());
        Self {
            config: Arc::new(config),
            db: Arc::new(db),
            manager: Arc::new(manager),
            throttle: Arc::new(crate::auth::TokenThrottle::default()),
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
    resp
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
        .route("/admin/clients/{id}", delete(a::revoke_client))
        .route(
            "/admin/api-keys",
            post(a::create_api_key).get(a::list_api_keys),
        )
        .route("/admin/api-keys/{id}", delete(a::revoke_api_key))
        .route("/admin/audit", get(a::audit))
        // instâncias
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
        // mensagens
        .route("/instances/{id}/messages/text", post(messages::send_text))
        .route("/instances/{id}/messages/media", post(messages::send_media))
        .route("/instances/{id}/messages/react", post(messages::react))
        .route("/instances/{id}/messages/edit", post(messages::edit))
        .route("/instances/{id}/messages/revoke", post(messages::revoke))
        .route("/instances/{id}/messages/search", get(chats::search))
        // chats
        .route("/instances/{id}/chats", get(chats::list))
        .route("/instances/{id}/chats/{jid}/messages", get(chats::messages))
        .route(
            "/instances/{id}/chats/{jid}/backfill",
            post(chats::backfill),
        )
        // grupos
        .route("/instances/{id}/groups", post(groups::create))
        .route("/instances/{id}/groups/{jid}/members", get(groups::members))
        .route(
            "/instances/{id}/groups/{jid}/subject",
            patch(groups::subject),
        )
        // eventos
        .route("/instances/{id}/events", get(events::sse))
        .route("/instances/{id}/webhook/test", post(events::webhook_test))
        // openapi + docs
        .route(
            "/openapi.json",
            get(|| async { axum::Json(crate::openapi::doc_json()) }),
        )
        .route(
            "/docs",
            get(|| async { axum::response::Html(include_str!("../ui/docs.html")) }),
        )
        // saúde
        .route("/healthz", get(|| async { "ok" }))
        .layer(axum::middleware::from_fn(security_headers))
        .layer(TraceLayer::new_for_http())
        .layer(CorsLayer::permissive())
        .with_state(state.clone());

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

    app
}

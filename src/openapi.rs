//! Documento OpenAPI 3.1 gerado via utoipa.

use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::openapi::{Components, OpenApi as OpenApiDoc};
use utoipa::OpenApi;

use crate::{auth::routes as a, routes::*};

#[derive(OpenApi)]
#[openapi(
    info(
        title = "pulso-api",
        version = "0.1.0",
        description = "API HTTP multi-conta para WhatsApp (Pulso). Autenticação: OAuth2 client_credentials (Bearer JWT) ou `X-API-Key`/`Bearer` com `pk_<id>.<secret>`."
    ),
    paths(
        a::token,
        a::create_client,
        a::list_clients,
        a::revoke_client,
        a::create_api_key,
        a::list_api_keys,
        a::revoke_api_key,
        a::audit,
        instances::create,
        instances::list,
        instances::get_one,
        instances::update,
        instances::remove,
        instances::qr,
        instances::connect,
        instances::disconnect,
        instances::logout,
        messages::send_text,
        messages::send_media,
        messages::react,
        messages::edit,
        messages::revoke,
        chats::list,
        chats::messages,
        chats::search,
        chats::backfill,
        groups::create,
        groups::members,
        groups::subject,
        events::sse,
        events::webhook_test,
    ),
    components(schemas(
        a::TokenRequest,
        a::TokenResponse,
        a::CreateClient,
        a::CreateApiKey,
        instances::CreateInstance,
        instances::UpdateInstance,
        messages::SendText,
        messages::SendMedia,
        messages::React,
        messages::Edit,
        messages::Revoke,
        groups::CreateGroup,
        groups::SetSubject,
    ))
)]
struct ApiDoc;

/// Documento final com os esquemas de segurança declarados.
pub fn doc() -> OpenApiDoc {
    let mut doc = ApiDoc::openapi();
    let mut components = doc.components.take().unwrap_or_else(Components::new);
    components.add_security_scheme(
        "bearer",
        SecurityScheme::Http(
            HttpBuilder::new()
                .scheme(HttpAuthScheme::Bearer)
                .bearer_format("JWT ou pk_<id>.<secret>")
                .build(),
        ),
    );
    components.add_security_scheme(
        "api_key",
        SecurityScheme::ApiKey(utoipa::openapi::security::ApiKey::Header(
            utoipa::openapi::security::ApiKeyValue::new("X-API-Key"),
        )),
    );
    doc.components = Some(components);
    doc
}

pub fn doc_json() -> serde_json::Value {
    serde_json::from_str(&doc_string()).unwrap_or_else(|_| serde_json::json!({}))
}

/// Texto JSON para `--dump-openapi`.
pub fn doc_string() -> String {
    doc().to_json().unwrap_or_else(|_| "{}".into())
}

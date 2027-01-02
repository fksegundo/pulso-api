//! Documento OpenAPI 3.1 gerado via utoipa.

use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::openapi::{Components, OpenApi as OpenApiDoc};
use utoipa::OpenApi;

use crate::{auth::routes as a, routes::*};

#[derive(OpenApi)]
#[openapi(
    info(
        title = "pulso-api",
        version = "0.2.0",
        description = "Multi-account, multi-platform (WhatsApp + Telegram) HTTP API built on [pulso](https://github.com/fksegundo/pulso).\n\
\n\
## Authentication\n\
Two credential types share the same authorization engine:\n\
- **OAuth2 JWT** — `POST /oauth/token` (`client_credentials`), then `Authorization: Bearer <jwt>`. Short-lived, real-time revocable.\n\
- **Scoped API keys** — `X-API-Key: pk_<id>.<secret>` (or the same value as a Bearer token). Long-lived, optional expiry.\n\
\n\
## Scopes\n\
`admin`, `instances:read`, `instances:write`, `messages:send`, `messages:read`, `groups:write`, `events:subscribe`.\n\
Credentials also carry an instance allowlist (`[\"*\"]` or explicit ids) — a request fails with 403 when the target instance is not allowed, even with the right scope.\n\
\n\
## Errors\n\
`{\"error\":{\"code\":\"...\",\"message\":\"...\"}}` with idiomatic status codes: 400 invalid input, 401 bad/expired/revoked credential,\n\
403 missing scope or instance not allowed, 404 unknown instance, 409 wrong instance state (not connected, not pairing), 502 WhatsApp upstream failure.\n\
\n\
## Events\n\
Live data comes two ways: **SSE** (`GET /instances/{id}/events`) for server-side consumers, and **webhooks** signed with\n\
HMAC-SHA256 (`X-Pulso-Signature-256: sha256=<hex>` over `<timestamp>.<body>`) with exponential-backoff retries.\n\
\n\
> Unofficial client — not affiliated with Meta/WhatsApp. Accounts can be banned; use a secondary number.",
        license(name = "MIT", url = "https://github.com/fksegundo/pulso-api/blob/main/LICENSE"),
        contact(name = "pulso-api repository", url = "https://github.com/fksegundo/pulso-api")
    ),
    tags(
        (name = "auth", description = "OAuth2 token issuance"),
        (name = "admin", description = "Credential management and audit — requires the `admin` scope"),
        (name = "instances", description = "Multi-account lifecycle: create, pair, connect, wipe"),
        (name = "messages", description = "Sending: text, media, contacts, GIFs, Status, reactions, edits, revocations"),
        (name = "chats", description = "Reading: chat list, history, FTS5 search, media download, read/typing, backfill"),
        (name = "contacts", description = "Number verification (usync), avatars and presence subscriptions"),
        (name = "groups", description = "Group creation, membership, invites, subject, description and leave"),
        (name = "events", description = "Real-time delivery: SSE streams, webhook testing and DLQ/retry"),
    ),
    paths(
        a::token,
        a::create_client,
        a::list_clients,
        a::update_client,
        a::revoke_client,
        a::create_api_key,
        a::list_api_keys,
        a::update_api_key,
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
        instances::tg_auth_qr,
        instances::tg_auth_phone,
        instances::tg_auth_code,
        instances::tg_auth_password,
        instances::tg_auth_bot,
        messages::send_text,
        messages::send_media,
        messages::react,
        messages::edit,
        messages::revoke,
        messages::send_contact,
        messages::send_gif,
        messages::post_text_status,
        messages::post_image_status,
        messages::forward,
        chats::list,
        chats::messages,
        chats::search,
        chats::backfill,
        chats::mark_read,
        chats::typing,
        chats::set_pin,
        chats::set_mute,
        chats::chat_media,
        chats::download_media,
        chats::list_all,
        chats::search_all,
        contacts::check_numbers,
        contacts::avatar,
        contacts::subscribe_presence,
        groups::create,
        groups::members,
        groups::subject,
        groups::participants,
        groups::invite_code,
        groups::revoke_invite,
        groups::leave,
        groups::description,
        events::sse,
        events::sse_all,
        events::webhook_test,
        events::webhook_deliveries,
        events::webhook_retry,
    ),
    components(schemas(
        a::TokenRequest,
        a::TokenResponse,
        a::CreateClient,
        a::UpdateClient,
        a::CreateApiKey,
        a::UpdateApiKey,
        instances::CreateInstance,
        instances::UpdateInstance,
        instances::TgPhone,
        instances::TgCode,
        instances::TgPassword,
        instances::TgBotToken,
        messages::SendText,
        messages::SendMedia,
        messages::React,
        messages::Edit,
        messages::Revoke,
        messages::SendContact,
        messages::SendGif,
        messages::TextStatus,
        messages::ImageStatus,
        messages::ForwardMessages,
        chats::MarkRead,
        chats::TypingState,
        chats::PinChat,
        chats::MuteChat,
        contacts::CheckNumbers,
        groups::CreateGroup,
        groups::SetSubject,
        groups::UpdateParticipants,
        groups::SetDescription,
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

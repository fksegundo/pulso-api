<p align="center">
  <img src="docs/assets/pulso-icon.svg" width="84" alt="Pulso logo" />
</p>

<h1 align="center">Pulso API</h1>

<p align="center">
  <strong>Multi-account WhatsApp + Telegram HTTP API built with Rust & Axum.</strong><br/>
  OAuth2 + scoped API keys. Webhooks, SSE and OpenAPI 3.1.
</p>

<p align="center">
  <strong>English</strong> · <a href="README.pt-BR.md">Português (BR)</a> · <a href="https://fksegundo.github.io/pulso-api/">Website</a> · <a href="https://fksegundo.github.io/pulso-api/api/">API Reference</a> · <a href="https://github.com/fksegundo/pulso/releases/latest">Pulso Desktop</a>
</p>

---

> **Disclaimer:** pulso-api is an independent, unofficial open-source project implementing the WhatsApp Web multi-device protocol, built on top of [pulso](https://github.com/fksegundo/pulso) (`rz-client`, `rz-store`, `rz-control`). It is not affiliated with or endorsed by Meta or WhatsApp. Accounts can be banned — **use a secondary number**. Use at your own discretion.

## Screenshots

### Login
<p align="center">
  <img src="docs/assets/admin-login.png" width="760" alt="pulso-api admin login screen" />
</p>

### Instances
<p align="center">
  <img src="docs/assets/admin-instances.png" width="760" alt="pulso-api instance management" />
</p>

### Live Pairing QR Code
<p align="center">
  <img src="docs/assets/admin-qr.png" width="760" alt="pulso-api live QR pairing" />
</p>

### Access Management
<p align="center">
  <img src="docs/assets/admin-access.png" width="760" alt="pulso-api OAuth clients and API keys" />
</p>

## Features

- **Multi-account & multi-platform**: each instance is fully isolated in `$PULSO_DATA_DIR/instances/<id>/` with its own `session.db` (exclusive `flock` — two processes can never share one account database). Instances are typed `whatsapp` or `telegram` — create, pair and operate both side by side.
- **OAuth2 `client_credentials`**: JWT (HS256) with configurable TTL, granular scopes (`admin`, `instances:read/write`, `messages:send/read`, `groups:write`, `events:subscribe`), per-instance allowlists and real-time revocation.
- **Scoped API keys**: `pk_<id>.<secret>` via `X-API-Key` or `Authorization: Bearer`, with optional expiration — same authorization engine as JWT.
- **End-to-end encryption**: inherits pulso's sans-IO implementation of Noise, X3DH, Double Ratchet and Group Sender Keys. Keys and message contents never hit the logs.
- **Telegram auth**: full login flows over HTTP — QR token refresh, phone + code, cloud-password 2FA (SRP) and bot token (`POST /instances/{id}/auth/{qr,phone,code,password,bot}`). Requires `api_id`/`api_hash` per instance or server-wide `PULSO_TG_API_ID`/`PULSO_TG_API_HASH`.
- **Messaging**: text, replies, media (base64 or URL: image, video, audio, document, sticker), reactions, edit, revoke-for-everyone — same routes for both platforms.
- **Cross-instance forwarding**: `POST /instances/{id}/messages/forward` moves text and media between instances — including WhatsApp ↔ Telegram — validating `messages:read` on the source and `messages:send` on the destination.
- **Aggregated views**: `GET /chats` and `GET /messages/search` span every instance the credential can read, each item tagged with `platform` and instance.
- **Chats & history**: chat list, paginated history, FTS5 search and on-demand backfill from the phone.
- **Groups**: create, list members, change subject.
- **Real-time events**: SSE per instance with `chat`/`events` filters, plus signed webhooks (HMAC-SHA256, exponential backoff retry) — every payload carries the instance `platform`.
- **OpenAPI 3.1**: interactive Scalar UI at `/docs`, machine-readable `/openapi.json`, `--dump-openapi` CLI flag for CI.
- **Optional admin panel**: lightweight embedded SPA at `/ui` (enabled only with `PULSO_ADMIN_UI=true`) — instances with live status and pairing QR, access management, webhook configuration, audit trail.
- **Audit**: every admin mutation is recorded and queryable via `GET /admin/audit`.

## Quickstart

```bash
cargo run --release
# first boot prints the admin client_id/client_secret exactly once
```

Environment variables: `PULSO_BIND` (default `0.0.0.0:8080`), `PULSO_DATA_DIR` (`./data`),
`PULSO_JWT_SECRET` (otherwise generates `data/jwt.key`), `PULSO_TOKEN_TTL_SECS` (900),
`PULSO_ADMIN_UI` (`true` mounts `/ui`), `PULSO_ADMIN_CLIENT_ID`,
`PULSO_ADMIN_CLIENT_SECRET`, `PULSO_TG_API_ID` / `PULSO_TG_API_HASH` (Telegram app
credentials from [my.telegram.org](https://my.telegram.org) — server-wide default for new telegram instances).

```bash
# 1. admin token
TOKEN=$(curl -s localhost:8080/oauth/token -d grant_type=client_credentials \
  -d client_id=admin -d client_secret=<secret> | jq -r .access_token)

# 2. create an instance (auto_connect starts pairing)
curl -X POST localhost:8080/instances -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"id":"store-1","auto_connect":true}'

# 3. pairing QR
curl -s localhost:8080/instances/store-1/qr -H "Authorization: Bearer $TOKEN" | jq -r .svg

# telegram instance: platform + auth flow
curl -X POST localhost:8080/instances -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"id":"tg-bot","platform":"telegram","auto_connect":true}'
curl -X POST localhost:8080/instances/tg-bot/auth/bot -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"bot_token":"123456:ABC-DEF..."}'

# 4. send text
curl -X POST localhost:8080/instances/store-1/messages/text \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"to":"5511999999999","text":"hello"}'
```

## Route map

| Area | Routes |
|---|---|
| Auth | `POST /oauth/token`; `GET /docs`, `GET /openapi.json`, `GET /ui` |
| Admin | `/admin/clients`, `/admin/api-keys`, `GET /admin/audit` |
| Instances | `POST/GET /instances`, `GET/PATCH/DELETE /instances/{id}`, `GET {id}/qr`, `POST {id}/connect\|disconnect\|logout`, `POST {id}/auth/{qr,phone,code,password,bot}` (Telegram) |
| Messages | `POST /instances/{id}/messages/{text,media,react,edit,revoke,forward}`, `GET .../messages/search` |
| Chats | `GET /instances/{id}/chats`, `GET {id}/chats/{jid}/messages`, `POST {id}/chats/{jid}/backfill`; aggregated `GET /chats`, `GET /messages/search` |
| Groups | `POST /instances/{id}/groups`, `GET {id}/groups/{jid}/members`, `PATCH {id}/groups/{jid}/subject` |
| Events | `GET /instances/{id}/events` (SSE), `POST {id}/webhook/test` |

## Documentation

- [Authentication & scopes](docs/auth.md)
- [Instance lifecycle](docs/instances.md)
- [Webhooks & signatures](docs/webhooks.md)
- [Deployment (Docker, compose, CI)](docs/deployment.md)
- [Website](https://fksegundo.github.io/pulso-api/) · [Interactive API reference](https://fksegundo.github.io/pulso-api/api/)

## Docker

```bash
docker compose up -d   # multi-stage build, volume at /data
```

## Development

```bash
cp .cargo/config.toml.example .cargo/config.toml   # [patch] → ../Rustzap for joint local dev
export PATH="$HOME/.cargo/bin:$PATH"
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
cargo run -- --dump-openapi > docs/openapi.json    # export the schema
```

> With the patch active, Cargo rewrites `Cargo.lock` to the local path
> sources — the committed lockfile is the one generated **without** the
> patch (git sources). Do not commit that local churn.

Each instance lives in `$PULSO_DATA_DIR/instances/<id>/` with a `flock`-locked
`session.db` — never run two processes on the same database.

## License

Released under the [MIT License](LICENSE).

# pulso-api

API HTTP multi-conta para WhatsApp, em Rust + Axum, no estilo Evolution API.
Consome os crates core do [pulso](https://github.com/fksegundo/pulso)
(`rz-client`, `rz-store`, `rz-control`) — cliente nativo do protocolo
WhatsApp Web multidevice.

> Cliente não oficial: use **número secundário**. Contas podem ser banidas.

## Subindo

```bash
cargo run --release
# primeiro boot imprime client_id/client_secret admin uma única vez
```

Variáveis: `PULSO_BIND` (default `0.0.0.0:8080`), `PULSO_DATA_DIR` (`./data`),
`PULSO_JWT_SECRET` (senão gera `data/jwt.key`), `PULSO_TOKEN_TTL_SECS` (900),
`PULSO_ADMIN_UI` (`true` monta `/ui`), `PULSO_ADMIN_CLIENT_ID`,
`PULSO_ADMIN_CLIENT_SECRET`.

```bash
# 1. token admin
TOKEN=$(curl -s localhost:8080/oauth/token -d grant_type=client_credentials \
  -d client_id=admin -d client_secret=<secret> | jq -r .access_token)

# 2. criar instância (auto_connect dispara o pareamento)
curl -X POST localhost:8080/instances -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"id":"loja-1","auto_connect":true}'

# 3. QR de pareamento
curl -s localhost:8080/instances/loja-1/qr -H "Authorization: Bearer $TOKEN" | jq -r .svg

# 4. enviar texto
curl -X POST localhost:8080/instances/loja-1/messages/text \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"to":"5511999999999","text":"olá"}'
```

## Mapa

| Área | Rotas |
|---|---|
| Auth | `POST /oauth/token`; `GET /docs`, `GET /openapi.json`, `GET /ui` |
| Admin | `/admin/clients`, `/admin/api-keys`, `GET /admin/audit` |
| Instâncias | `POST/GET /instances`, `GET/PATCH/DELETE /instances/{id}`, `GET {id}/qr`, `POST {id}/connect|disconnect|logout` |
| Mensagens | `POST /instances/{id}/messages/{text,media,react,edit,revoke}`, `GET .../messages/search` |
| Chats | `GET /instances/{id}/chats`, `GET {id}/chats/{jid}/messages`, `POST {id}/chats/{jid}/backfill` |
| Grupos | `POST /instances/{id}/groups`, `GET {id}/groups/{jid}/members`, `PATCH {id}/groups/{jid}/subject` |
| Eventos | `GET /instances/{id}/events` (SSE), `POST {id}/webhook/test` |

Docs: [auth](docs/auth.md) · [instâncias](docs/instances.md) ·
[webhooks](docs/webhooks.md) · [deploy](docs/deployment.md)

## Desenvolvimento

```bash
cp .cargo/config.toml.example .cargo/config.toml   # patch p/ ../Rustzap
export PATH="$HOME/.cargo/bin:$PATH"
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
cargo run -- --dump-openapi > docs/openapi.json    # exporta o schema
```

> Com o patch ativo, o Cargo reescreve o `Cargo.lock` para as fontes
> locais — o lockfile commitado é o gerado **sem** patch (fonte git).
> Não commite o churn local dele.

Cada instância vive em `$PULSO_DATA_DIR/instances/<id>/` com `session.db`
travado via `flock` — nunca rode dois processos no mesmo banco.

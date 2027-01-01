<p align="center">
  <img src="docs/assets/pulso-icon.svg" width="84" alt="Logo do Pulso" />
</p>

<h1 align="center">Pulso API</h1>

<p align="center">
  <strong>API HTTP multi-conta para WhatsApp + Telegram em Rust & Axum.</strong><br/>
  OAuth2 + API keys com escopo. Webhooks, SSE e OpenAPI 3.1.
</p>

<p align="center">
  <a href="README.md">English</a> · <strong>Português (BR)</strong> · <a href="https://fksegundo.github.io/pulso-api/">Website</a> · <a href="https://fksegundo.github.io/pulso-api/api/">Referência da API</a> · <a href="https://github.com/fksegundo/pulso/releases/latest">Pulso Desktop</a>
</p>

---

> **Aviso:** pulso-api é um projeto open-source independente e não oficial que implementa o protocolo WhatsApp Web multidevice, construído sobre o [pulso](https://github.com/fksegundo/pulso) (`rz-client`, `rz-store`, `rz-control`). Não é afiliado nem endossado pela Meta ou pelo WhatsApp. Contas podem ser banidas — **use um número secundário**. Use por sua conta e risco.

## Capturas de tela

### Login
<p align="center">
  <img src="docs/assets/admin-login.png" width="760" alt="Tela de login do painel admin" />
</p>

### Instâncias
<p align="center">
  <img src="docs/assets/admin-instances.png" width="760" alt="Gerenciamento de instâncias" />
</p>

### QR Code de pareamento ao vivo
<p align="center">
  <img src="docs/assets/admin-qr.png" width="760" alt="QR de pareamento ao vivo" />
</p>

### Gerenciamento de acessos
<p align="center">
  <img src="docs/assets/admin-access.png" width="760" alt="Clientes OAuth e API keys" />
</p>

## Funcionalidades

- **Multi-conta e multiplataforma**: cada instância é totalmente isolada em `$PULSO_DATA_DIR/instances/<id>/` com seu próprio `session.db` (`flock` exclusivo — dois processos nunca compartilham o banco de uma conta). Instâncias são tipadas `whatsapp` ou `telegram` — crie, autentique e opere as duas lado a lado.
- **OAuth2 `client_credentials`**: JWT (HS256) com TTL configurável, escopos granulares (`admin`, `instances:read/write`, `messages:send/read`, `groups:write`, `events:subscribe`), restrição por instância e revogação em tempo real.
- **API keys com escopo**: `pk_<id>.<secret>` via `X-API-Key` ou `Authorization: Bearer`, com expiração opcional — mesmo motor de autorização do JWT.
- **Criptografia de ponta a ponta**: herda a implementação sans-IO do pulso (Noise, X3DH, Double Ratchet e Sender Keys de grupo). Chaves e conteúdo de mensagens nunca aparecem em logs.
- **Autenticação Telegram**: fluxos completos de login por HTTP — refresh de QR, telefone + código, senha de nuvem 2FA (SRP) e token de bot (`POST /instances/{id}/auth/{qr,phone,code,password,bot}`). Exige `api_id`/`api_hash` por instância ou `PULSO_TG_API_ID`/`PULSO_TG_API_HASH` no servidor.
- **Mensagens**: texto, replies, mídia (base64 ou URL: imagem, vídeo, áudio, documento, sticker), reações, edição e revogação para todos — as mesmas rotas nas duas plataformas.
- **Encaminhamento entre instâncias**: `POST /instances/{id}/messages/forward` move texto e mídia entre instâncias — inclusive WhatsApp ↔ Telegram — validando `messages:read` na origem e `messages:send` no destino.
- **Visões agregadas**: `GET /chats` e `GET /messages/search` atravessam todas as instâncias que a credencial pode ler, cada item marcado com `platform` e instância.
- **Chats e histórico**: lista de conversas, histórico paginado, busca FTS5 e backfill sob demanda a partir do telefone.
- **Grupos**: criação, listagem de membros e troca de assunto.
- **Eventos em tempo real**: SSE por instância com filtros `chat`/`events`, além de webhooks assinados (HMAC-SHA256, retry com backoff exponencial) — todo payload carrega a `platform` da instância.
- **OpenAPI 3.1**: UI interativa Scalar em `/docs`, `/openapi.json` legível por máquina e flag `--dump-openapi` para CI.
- **Painel admin opcional**: SPA leve embutida em `/ui` (montada somente com `PULSO_ADMIN_UI=true`) — instâncias com status e QR de pareamento ao vivo, gerenciamento de acessos, configuração de webhooks e trilha de auditoria.
- **Auditoria**: toda mutação administrativa é registrada e consultável via `GET /admin/audit`.

## Subindo

```bash
cargo run --release
# o primeiro boot imprime client_id/client_secret admin uma única vez
```

Variáveis: `PULSO_BIND` (default `0.0.0.0:8080`), `PULSO_DATA_DIR` (`./data`),
`PULSO_JWT_SECRET` (senão gera `data/jwt.key`), `PULSO_TOKEN_TTL_SECS` (900),
`PULSO_ADMIN_UI` (`true` monta `/ui`), `PULSO_ADMIN_CLIENT_ID`,
`PULSO_ADMIN_CLIENT_SECRET`, `PULSO_TG_API_ID` / `PULSO_TG_API_HASH` (credenciais de
aplicativo Telegram do [my.telegram.org](https://my.telegram.org) — padrão do servidor para novas instâncias telegram).

```bash
# 1. token admin
TOKEN=$(curl -s localhost:8080/oauth/token -d grant_type=client_credentials \
  -d client_id=admin -d client_secret=<secret> | jq -r .access_token)

# 2. criar instância (auto_connect dispara o pareamento)
curl -X POST localhost:8080/instances -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"id":"loja-1","auto_connect":true}'

# 3. QR de pareamento
curl -s localhost:8080/instances/loja-1/qr -H "Authorization: Bearer $TOKEN" | jq -r .svg

# instância telegram: plataforma + fluxo de auth
curl -X POST localhost:8080/instances -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"id":"tg-bot","platform":"telegram","auto_connect":true}'
curl -X POST localhost:8080/instances/tg-bot/auth/bot -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"bot_token":"123456:ABC-DEF..."}'

# 4. enviar texto
curl -X POST localhost:8080/instances/loja-1/messages/text \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"to":"5511999999999","text":"olá"}'
```

## Mapa de rotas

| Área | Rotas |
|---|---|
| Auth | `POST /oauth/token`; `GET /docs`, `GET /openapi.json`, `GET /ui` |
| Admin | `/admin/clients`, `/admin/api-keys`, `GET /admin/audit` |
| Instâncias | `POST/GET /instances`, `GET/PATCH/DELETE /instances/{id}`, `GET {id}/qr`, `POST {id}/connect\|disconnect\|logout`, `POST {id}/auth/{qr,phone,code,password,bot}` (Telegram) |
| Mensagens | `POST /instances/{id}/messages/{text,media,react,edit,revoke,forward}`, `GET .../messages/search` |
| Chats | `GET /instances/{id}/chats`, `GET {id}/chats/{jid}/messages`, `POST {id}/chats/{jid}/backfill`; agregadas `GET /chats`, `GET /messages/search` |
| Grupos | `POST /instances/{id}/groups`, `GET {id}/groups/{jid}/members`, `PATCH {id}/groups/{jid}/subject` |
| Eventos | `GET /instances/{id}/events` (SSE), `POST {id}/webhook/test` |

## Documentação

- [Autenticação e escopos](docs/auth.md)
- [Ciclo de vida das instâncias](docs/instances.md)
- [Webhooks e assinaturas](docs/webhooks.md)
- [Deploy (Docker, compose, CI)](docs/deployment.md)
- [Website](https://fksegundo.github.io/pulso-api/) · [Referência interativa da API](https://fksegundo.github.io/pulso-api/api/)

## Docker

```bash
docker compose up -d   # build multi-stage, volume em /data
```

## Desenvolvimento

```bash
cp .cargo/config.toml.example .cargo/config.toml   # [patch] → ../Rustzap p/ dev local conjunto
export PATH="$HOME/.cargo/bin:$PATH"
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
cargo run -- --dump-openapi > docs/openapi.json    # exporta o schema
```

> Com o patch ativo, o Cargo reescreve o `Cargo.lock` para as fontes
> locais — o lockfile commitado é o gerado **sem** patch (fonte git).
> Não commite o churn local dele.

Cada instância vive em `$PULSO_DATA_DIR/instances/<id>/` com `session.db`
travado via `flock` — nunca rode dois processos no mesmo banco.

## Licença

Distribuído sob a [Licença MIT](LICENSE).

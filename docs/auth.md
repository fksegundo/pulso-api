# Autenticação e autorização

Dois mecanismos, um único motor de autorização (`Grant` = escopos + instâncias).

## OAuth2 `client_credentials`

```bash
curl -X POST /oauth/token \
  -d grant_type=client_credentials -d client_id=cl_x -d client_secret=...
# JSON também funciona: {"grant_type":"client_credentials","client_id":"...","client_secret":"..."}
```

Resposta: `{"access_token": "<jwt>", "token_type": "Bearer", "expires_in": 900}`.

O JWT é HS256 assinado com `PULSO_JWT_SECRET` (ou `data/jwt.key`, gerado com
permissão 0600). Claims: `sub`, `name`, `scopes`, `instances`, `iat`, `exp`.
TTL via `PULSO_TOKEN_TTL_SECS`.

**Revogação em tempo real**: cada request com JWT consulta `client_active`
no banco — revogar o cliente derruba tokens ainda válidos na hora.

## Scoped API Keys

Formato `pk_<id>.<secret>` (segredo de 32 bytes aleatórios; no banco só o
SHA-256 — segredos de clientes OAuth usam Argon2id). Apresentar via:

```
X-API-Key: pk_xxxx.yyyy
# ou
Authorization: Bearer pk_xxxx.yyyy
```

`expires_at` (epoch) opcional; chave expirada responde `401`.

## Escopos

`admin` cobre tudo. Granulares:

| Escopo | Libera |
|---|---|
| `instances:read` | GET instâncias |
| `instances:write` | criar/remover, connect, disconnect, logout, **QR de pareamento** |
| `messages:send` | envio de texto/mídia/react/edit/revoke |
| `messages:read` | chats, histórico, busca, backfill, membros de grupo |
| `groups:write` | criar grupo, mudar assunto |
| `events:subscribe` | SSE e teste de webhook |

`instances` restringe a `["*"]` ou uma lista de ids; `admin` ignora a
restrição. Falta de escopo → `403`; instância fora da lista → `403`.

## Bootstrap

Na primeira subida (tabela vazia) um cliente `admin` é criado. Com
`PULSO_ADMIN_CLIENT_ID`+`PULSO_ADMIN_CLIENT_SECRET` (sempre o par — metade
aborta a subida com erro) as credenciais são as suas e nada é impresso;
sem elas, um par aleatório é **impresso uma única vez** no stdout.
Ids fixos seguem `[a-zA-Z0-9._-]{2,64}`; segredos curtos (<16) geram aviso
no log — prefira aleatórios.

## Proteção do endpoint de token

`/oauth/token` estrangula força bruta por `client_id`: 10 falhas seguidas
em 5 minutos → `429` até a janela fechar (mesmo com o segredo certo).
Falhas e bloqueios vão para `audit` (`oauth.token.failed` /
`oauth.token.throttled`) — **nunca** o segredo. Em produção, some rate
limit por IP no proxy reverso (segredos de clientes legítimos são longos
e aleatórios; o risco real são segredos fixos fracos escolhidos a dedo).

## Admin

Todas exigem `admin` e gravam em `audit` (ator, ação, alvo):

- `POST /admin/clients` `{name, scopes[], instances[], client_id?, client_secret?}` → devolve `secret` **uma vez**
- `GET /admin/clients`, `DELETE /admin/clients/{id}`
- `POST /admin/api-keys` `{name, scopes[], instances[], expires_at?}` → devolve `key` **uma vez**
- `GET /admin/api-keys`, `DELETE /admin/api-keys/{id}`
- `GET /admin/audit?limit=N`

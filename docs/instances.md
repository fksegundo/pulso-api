# Instâncias (contas WhatsApp e Telegram)

Cada instância é um diretório `$PULSO_DATA_DIR/instances/<id>/` com
`session.db` aberto via `Store::open_locked` (flock exclusivo),
`session.lock` e `media/` próprios — mídia e avatares nunca cruzam
instâncias. Um processo por banco — duas instâncias na mesma sessão
corrompem o ratchet Signal e são derrubadas pelo servidor.

`id`: `[a-z0-9_-]{2,48}` (validado; sem ele o id poderia virar path
traversal). `platform`: `whatsapp` (padrão) ou `telegram`, definida na
criação e imutável. Estados: `disconnected` → `connecting` → `qr` →
`connected`; `logged_out` quando o servidor revoga a sessão ou `logout`
é chamado. Instâncias Telegram têm três estados extras de autenticação:
`tg_awaiting_phone`, `tg_awaiting_code` e `tg_awaiting_password`.

## Rotas

- `POST /instances` `{id?, platform?, label?, tg_api_id?, tg_api_hash?, webhook_url?, webhook_secret?, events?, auto_connect?}`
- `GET /instances` — filtra pelas instâncias visíveis à credencial
- `GET /instances/{id}` — estado, `platform`, `label`, `paired` e `me` normalizado (`jid/lid/push_name` no WhatsApp; `user_id/username/phone/display_name/is_bot` no Telegram)
- `PATCH /instances/{id}` — `webhook_url`, `webhook_secret`, `events`, `auto_connect` (webhook atualiza sem reiniciar)
- `DELETE /instances/{id}` — desconecta, solta a trava e apaga o diretório
- `GET /instances/{id}/qr` → `{qr, svg, age_secs}` (`409` fora de pareamento; refs expiram ~20s, novas chegam sozinhas — o estado `qr` se mantém). No Telegram o payload é `tg://login?token=...`
- `POST /instances/{id}/connect` — conexão em background; em conta nova, observar `GET .../qr` ou o evento `qr` no SSE
- `POST /instances/{id}/disconnect` — desconecta sem reconectar
- `POST /instances/{id}/logout` — desconecta e apaga credenciais (`wipe_account`); `connect` seguinte entra em pareamento novo

## Autenticação Telegram

Credenciais de aplicativo: `tg_api_id`/`tg_api_hash` por instância na
criação, ou `PULSO_TG_API_ID`/`PULSO_TG_API_HASH` como padrão do servidor
(my.telegram.org). Fluxos, todos sob `instances:write`:

- `POST /instances/{id}/auth/qr` — inicia/reinicia o login por QR; o token chega por `GET .../qr` e pelo SSE
- `POST /instances/{id}/auth/phone` `{phone}` — envia o código (SMS/app); estado vira `tg_awaiting_code`
- `POST /instances/{id}/auth/code` `{code}` — valida o código: conclui o login ou avança para `tg_awaiting_password` retornando `{status, password_hint}`
- `POST /instances/{id}/auth/password` `{password}` — valida a senha de nuvem 2FA via SRP
- `POST /instances/{id}/auth/bot` `{bot_token}` — autentica bot direto, sem código

## Pareamento

1. `POST /instances` com `auto_connect: true` (ou `POST .../connect`)
2. Poll `GET .../qr` ou assine `events` por SSE até `pair_success`
3. `connected` ⇒ `me.jid` populado

## Observações de protocolo

- `disconnect` mantém credenciais; `logout` exige novo pareamento.
- Mídia recebida vai para o `media/` da própria instância — isolamento
  total entre contas.
- Mensagens enviadas por nós não voltam do servidor (a cópia DSM nunca
  retorna ao device emissor) — o store persiste a cópia local otimista.
- Eventos SSE e webhooks carregam `platform` em todos os payloads.
- `POST /instances/{id}/messages/forward` encaminha entre instâncias —
  inclusive WhatsApp ↔ Telegram — exigindo `messages:read` na origem e
  `messages:send` no destino. Aceita `from_chat` opcional (recomendado no
  Telegram onde `msg_id` numérico se repete entre chats).
- `GET /chats` e `GET /messages/search` agregam todas as instâncias visíveis
  à credencial e aceitam filtros `?platform=whatsapp|telegram` e `?instance=<id>`.
- `GET /events` abre um stream SSE unificado multi-instância (escopo
  `events:subscribe`), com filtros `instance`, `platform`, `chat` e `events`.
- `PATCH /instances/{id}/chats/{jid}/pin` e `.../mute` atualizam fixação e
  silenciamento (sincronizando remotamente no Telegram).
- `GET /instances/{id}/chats/{jid}/media` lista mídias da conversa (filtros
  `kind`, `q`, `limit`, `offset`), e `GET /instances/{id}/messages/{msg_id}/media`
  aceita `?chat=...` e baixa sob demanda (`download=true` por padrão).
- Canais `@newsletter` somente leitura expõem `read_only: true` na listagem de
  conversas, suportam `POST .../backfill` sem âncora e retornam `422` em tentativas de envio.

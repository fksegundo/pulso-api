# Eventos em tempo real

Dois canais por instância: **SSE** (cliente consome direto) e **webhooks**
(a API faz POST numa URL configurada).

## SSE — `GET /instances/{id}/events?chat=&events=`

Stream `text/event-stream`. Cada evento é `{event, ts, instance, ...}`
serializado por `rz_control::events::event_to_json` — o mesmo vocabulário
do socket de controle do desktop.

- `chat` — só eventos daquele chat (campo `chat` do evento)
- `events` — CSV de nomes (`message,receipt,presence,...`)

Nomes: `message`, `undecryptable`, `receipt`, `presence`, `reaction`,
`message_edited`, `message_revoked`, `qr`, `pair_success`, `pair_error`,
`connected`, `disconnected`, `logged_out`, `stream_error`,
`history_sync`, `offline_sync_preview`, `offline_sync_completed`,
`retry_request`, `media_ready`, `avatar_ready`, `appstate_synced`.

```
data: {"event":"message","chat":"55...@s.whatsapp.net","text":"...","ts":...}
```

## Webhooks

`webhook_url` na instância (criação ou `PATCH`). O dispatcher é uma fila
por instância:

- filtra por `events` da instância (vazio = todos)
- retry com backoff exponencial 1s→16s, até 5 tentativas
- `4xx` é definitivo (não retenta); `5xx`/erro de rede retenta

Headers enviados:

```
X-Pulso-Timestamp: 1735...
X-Pulso-Signature-256: sha256=<hmac_sha256(secret, "<ts>.<body>")>
```

A assinatura só existe quando `webhook_secret` está configurado — verifique
recomputando `HMAC_SHA256(secret, timestamp + "." + body)` em tempo
constante e rejeitando timestamps velhos (ex.: > 5 min) contra replay.

`POST /instances/{id}/webhook/test` dispara `{"event":"test"}` com a mesma
assinatura e devolve `{delivered, status|error}`.

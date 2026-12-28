# Instâncias (contas WhatsApp)

Cada instância é um diretório `$PULSO_DATA_DIR/instances/<id>/` com
`session.db` aberto via `Store::open_locked` (flock exclusivo),
`session.lock` e `media/`. Um processo por banco — duas instâncias na
mesma sessão corrompem o ratchet Signal e são derrubadas pelo servidor.

`id`: `[a-z0-9_-]{2,48}` (validado; sem ele o id poderia virar path
traversal). Estados: `disconnected` → `connecting` → `qr` → `connected`;
`logged_out` quando o servidor revoga a sessão ou `logout` é chamado.

## Rotas

- `POST /instances` `{id?, webhook_url?, webhook_secret?, events?, auto_connect?}`
- `GET /instances` — filtra pelas instâncias visíveis à credencial
- `GET /instances/{id}` — estado, `paired`, `me.jid/lid/push_name`
- `PATCH /instances/{id}` — `webhook_url`, `webhook_secret`, `events`, `auto_connect` (webhook atualiza sem reiniciar)
- `DELETE /instances/{id}` — desconecta, solta a trava e apaga o diretório
- `GET /instances/{id}/qr` → `{qr, svg, age_secs}` (`409` fora de pareamento; refs expiram ~20s, novas chegam sozinhas — o estado `qr` se mantém)
- `POST /instances/{id}/connect` — conexão em background; em conta nova, observar `GET .../qr` ou o evento `qr` no SSE
- `POST /instances/{id}/disconnect` — desconecta sem reconectar
- `POST /instances/{id}/logout` — desconecta e apaga credenciais (`wipe_account`); `connect` seguinte entra em pareamento novo

## Pareamento

1. `POST /instances` com `auto_connect: true` (ou `POST .../connect`)
2. Poll `GET .../qr` ou assine `events` por SSE até `pair_success`
3. `connected` ⇒ `me.jid` populado

## Observações de protocolo

- `disconnect` mantém credenciais; `logout` exige novo pareamento.
- Mídia recebida hoje vai para o diretório de mídia compartilhado do
  core (`media_dir()`); `media/` por instância já é criado para uso
  futuro.
- Mensagens enviadas por nós não voltam do servidor (a cópia DSM nunca
  retorna ao device emissor) — o store persiste a cópia local otimista.

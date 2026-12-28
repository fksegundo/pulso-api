#!/usr/bin/env python3
"""Gera openapi.pt-BR.json a partir de openapi.json (inglês).

Estratégia em três camadas:
1. OPS_PT / INFO_PT / TAGS_PT — substituição por caminho JSON (não depende do texto EN).
2. STR_PT — substituição por casamento exato de string, aplicada recursivamente
   (cobre descrições de campos de schema, parâmetros e respostas).
Strings sem tradução permanecem em inglês (degradação suave).

Uso: python3 docs/i18n/translate_openapi.py docs/openapi.json docs/openapi.pt-BR.json
"""

import json
import sys

INFO_PT = """API HTTP multi-conta para WhatsApp construída sobre o [pulso](https://github.com/fksegundo/pulso).

## Autenticação
Dois tipos de credencial compartilham o mesmo motor de autorização:
- **OAuth2 JWT** — `POST /oauth/token` (`client_credentials`), depois `Authorization: Bearer <jwt>`. Vida curta, revogação em tempo real.
- **API keys com escopo** — `X-API-Key: pk_<id>.<secret>` (ou o mesmo valor como Bearer). Vida longa, expiração opcional.

## Escopos
`admin`, `instances:read`, `instances:write`, `messages:send`, `messages:read`, `groups:write`, `events:subscribe`.
Credenciais também carregam uma lista de instâncias permitidas (`["*"]` ou ids explícitos) — a requisição falha com 403 quando a instância alvo não é permitida, mesmo com o escopo certo.

## Erros
`{"error":{"message":"..."}}` com códigos idiomáticos: 400 entrada inválida, 401 credencial inválida/expirada/revogada,
403 escopo ausente ou instância não permitida, 404 instância desconhecida, 409 estado errado da instância (não conectada, não está pareando), 502 falha no upstream do WhatsApp.

## Eventos
Dados em tempo real chegam de duas formas: **SSE** (`GET /instances/{id}/events`) para consumidores no servidor, e **webhooks** assinados com
HMAC-SHA256 (`X-Pulso-Signature-256: sha256=<hex>` sobre `<timestamp>.<body>`) com retentativas em backoff exponencial.

> Cliente não oficial — sem vínculo com a Meta/WhatsApp. Contas podem ser banidas; use um número secundário."""

TAGS_PT = {
    "auth": "Emissão de tokens OAuth2",
    "admin": "Gestão de credenciais e auditoria — exige o escopo `admin`",
    "instances": "Ciclo de vida multi-conta: criar, parear, conectar, apagar",
    "messages": "Envio: texto, mídia, reações, edições, revogações",
    "chats": "Leitura: lista de conversas, histórico local, busca FTS5, backfill",
    "groups": "Criação de grupos, membros e assunto",
    "events": "Entrega em tempo real: streams SSE e teste de webhooks",
}

# (path, method) -> {"summary": ..., "description": ...}
OPS_PT = {
    ("/oauth/token", "post"): {
        "summary": "Emitir token de acesso",
        "description": "Grant OAuth2 `client_credentials`. Aceita JSON **ou** `application/x-www-form-urlencoded`.\n\nO JWT retornado carrega os claims `sub`, `scopes`, `instances`, `iat` e `exp` e deve ser enviado como `Authorization: Bearer <token>`.\n\nOs tokens são validados contra o banco em toda requisição: revogar o cliente (DELETE `/admin/clients/{id}`) invalida seus tokens **imediatamente**, antes da expiração.\n\n```bash\ncurl -s localhost:8080/oauth/token \\\n  -d grant_type=client_credentials \\\n  -d client_id=admin -d client_secret=<secret>\n```",
    },
    ("/admin/clients", "post"): {
        "summary": "Criar cliente OAuth",
        "description": "Cria um cliente OAuth `client_credentials`. **O segredo é retornado somente nesta resposta** — guarde-o agora. Segredos são persistidos como hashes Argon2id. Exige o escopo `admin`; a ação é registrada na trilha de auditoria.",
    },
    ("/admin/clients", "get"): {
        "summary": "Listar clientes OAuth",
        "description": "Lista todos os clientes OAuth com id, nome, escopos, instâncias permitidas e status de revogação. Segredos nunca são incluídos.",
    },
    ("/admin/clients/{id}", "delete"): {
        "summary": "Revogar cliente OAuth",
        "description": "Revoga um cliente. Vale imediatamente: JWTs ainda válidos desse cliente passam a falhar com 401 na próxima requisição.",
    },
    ("/admin/api-keys", "post"): {
        "summary": "Criar API key com escopo",
        "description": "Cria uma API key de vida longa no formato `pk_<id>.<secret>`. **A chave é retornada somente nesta resposta** — apenas o SHA-256 dela é persistido.\n\nUse como `X-API-Key: pk_<id>.<secret>` ou `Authorization: Bearer pk_<id>.<secret>` — ambas passam pelo mesmo motor de autorização dos JWTs.",
    },
    ("/admin/api-keys", "get"): {
        "summary": "Listar API keys",
        "description": "Lista todas as API keys com id, nome, escopos, instâncias permitidas, expiração e status de revogação. O material da chave nunca é incluído.",
    },
    ("/admin/api-keys/{id}", "delete"): {
        "summary": "Revogar API key",
        "description": "Revoga uma API key. Vale imediatamente — requisições seguintes com ela falham com 401.",
    },
    ("/admin/audit", "get"): {
        "summary": "Ler a trilha de auditoria",
        "description": "Retorna as ações administrativas mais recentes (emissão de tokens, gestão de credenciais, ciclo de vida de instâncias), mais novas primeiro. Cada entrada tem `ts`, `actor`, `action` e `target`.",
    },
    ("/instances", "post"): {
        "summary": "Criar instância",
        "description": "Cria um slot isolado de conta WhatsApp. A instância ganha seu próprio diretório `$PULSO_DATA_DIR/instances/<id>/` com um `session.db` travado por `flock` — ele é aberto imediatamente, então colisão de id com uma instância rodando falha na hora.\n\nCom `auto_connect` (padrão) o cliente conecta no WhatsApp imediatamente; instâncias não pareadas entram no estado `qr` e o código de pareamento fica disponível em `GET /instances/{id}/qr`.\n\n**Escopo:** `instances:write`. A credencial também precisa ter a instância permitida (ou `[\"*\"]`).",
    },
    ("/instances", "get"): {
        "summary": "Listar instâncias",
        "description": "Lista as instâncias visíveis à credencial (admins veem todas). Cada entrada traz `state` (`disconnected` / `qr` / `connected` / `logged_out`), status de pareamento, o aparelho vinculado (`me`) e a configuração de webhook. **Escopo:** `instances:read`.",
    },
    ("/instances/{id}", "get"): {
        "summary": "Detalhar instância",
        "description": "Detalhes de uma única instância, mesmo formato das entradas da lista. **Escopo:** `instances:read`.",
    },
    ("/instances/{id}", "patch"): {
        "summary": "Atualizar instância",
        "description": "Atualiza parcialmente a configuração de webhook e o `auto_connect`. Campos ausentes não mudam; `null` explícito limpa `webhook_url`/`webhook_secret`. O dispatcher de webhook enxerga a nova configuração sem reiniciar. **Escopo:** `instances:write`.",
    },
    ("/instances/{id}", "delete"): {
        "summary": "Remover instância",
        "description": "Desconecta, solta a trava `flock` e **apaga o diretório inteiro da instância** — chaves de sessão, histórico e mídia inclusos. É irreversível; a sessão de aparelho vinculado **não** é revogada no servidor do WhatsApp (use `POST .../logout` antes se quiser isso). **Escopo:** `instances:write`.",
    },
    ("/instances/{id}/qr", "get"): {
        "summary": "Obter QR de pareamento",
        "description": "Retorna o código de pareamento atual tanto como string crua (`qr` — componha em qualquer renderizador de QR) quanto como SVG pronto. Os códigos rotacionam a cada ~20s durante o pareamento; `age_secs` diz a idade deste. Faça polling neste endpoint ou assine eventos `qr` via SSE.\n\nFalha com 409 a menos que a instância esteja no estado `qr`. **Escopo:** `instances:write` — quem tem o QR controla o pareamento, então ele é tratado como operação de escrita.",
    },
    ("/instances/{id}/connect", "post"): {
        "summary": "Conectar instância",
        "description": "Inicia a conexão WhatsApp em background. Instâncias não pareadas vão para o estado `qr`; as pareadas vão direto para `connected` após a sincronização inicial. **Escopo:** `instances:write`.",
    },
    ("/instances/{id}/disconnect", "post"): {
        "summary": "Desconectar instância",
        "description": "Fecha a conexão WhatsApp e **inibe o driver de reconexão automática** — a instância fica offline até `connect` ser chamado (ou o processo reiniciar com `auto_connect`). As chaves de sessão são preservadas. **Escopo:** `instances:write`.",
    },
    ("/instances/{id}/logout", "post"): {
        "summary": "Desvincular instância",
        "description": "Desconecta e apaga as credenciais locais da conta — o telefone mostra o aparelho vinculado como desconectado. Para usar a instância de novo é preciso um novo pareamento por QR. O histórico no store é preservado; só o material de chaves é apagado. **Escopo:** `instances:write`.",
    },
    ("/instances/{id}/messages/text", "post"): {
        "summary": "Enviar mensagem de texto",
        "description": "Envia uma mensagem de texto (opcionalmente como resposta citada) e retorna o stanza id atribuído.\n\nA entrega é cifrada ponta a ponta por aparelho. Um 200 significa que o servidor aceitou a stanza — a entrega real é acompanhada pelos eventos `receipt` via SSE/webhook.\n\n**Escopo:** `messages:send`. Falha com 409 quando a instância não está conectada/pareada.",
    },
    ("/instances/{id}/messages/media", "post"): {
        "summary": "Enviar mídia",
        "description": "Envia imagem, vídeo, áudio, mensagem de voz (`ptt`), documento ou figurinha. Forneça o conteúdo inline em `base64` ou como uma `url` http(s) que o servidor baixa.\n\nNotas por tipo: `image`/`video` ganham prévia inline; `ptt` renderiza como mensagem de voz reproduzível; `sticker` espera webp; `document` usa `filename` como nome do anexo.\n\n**Escopo:** `messages:send`.",
    },
    ("/instances/{id}/messages/react", "post"): {
        "summary": "Reagir a uma mensagem",
        "description": "Adiciona ou remove (com `emoji` vazio) uma reação. Em grupos passe `target_sender` com o autor original para que os aparelhos consigam chavear a reação corretamente. **Escopo:** `messages:send`.",
    },
    ("/instances/{id}/messages/edit", "post"): {
        "summary": "Editar mensagem",
        "description": "Edita uma mensagem enviada pela própria instância. O WhatsApp só permite editar mensagens próprias dentro de uma janela limitada (~15 minutos). **Escopo:** `messages:send`.",
    },
    ("/instances/{id}/messages/revoke", "post"): {
        "summary": "Revogar mensagem (apagar para todos)",
        "description": "Apaga uma mensagem para todos na conversa. Só funciona para mensagens enviadas por esta instância dentro da janela de tempo do WhatsApp. **Escopo:** `messages:send`.",
    },
    ("/instances/{id}/chats", "get"): {
        "summary": "Listar conversas",
        "description": "Retorna as conversas da instância vindas do store local, fixadas primeiro e depois as mais recentes. Cada resumo traz JID, nome de exibição, prévia da última mensagem, contagem de não lidas e timestamps. Populado pela sincronização inicial do pareamento e pelo tráfego ao vivo. **Escopo:** `messages:read`.",
    },
    ("/instances/{id}/chats/{jid}/messages", "get"): {
        "summary": "Ler histórico da conversa",
        "description": "Histórico local paginado de uma conversa, mais novas primeiro. Use o timestamp da mensagem mais antiga retornada como cursor `before` da próxima página. A profundidade do histórico depende do que o telefone sincronizou no pareamento mais o que chegou desde então; use `POST .../backfill` para puxar mais do telefone. **Escopo:** `messages:read`.",
    },
    ("/instances/{id}/messages/search", "get"): {
        "summary": "Buscar mensagens (FTS5)",
        "description": "Busca full-text nas mensagens armazenadas localmente usando SQLite FTS5 — opcionalmente restrita a uma única conversa. Apenas texto é indexado, nunca conteúdo de mídia. **Escopo:** `messages:read`.",
    },
    ("/instances/{id}/chats/{jid}/backfill", "post"): {
        "summary": "Solicitar backfill sob demanda",
        "description": "Pede ao telefone pareado ~50 mensagens mais antigas desta conversa (`HISTORY_SYNC_ON_DEMAND` do WhatsApp). Exige ao menos uma mensagem armazenada localmente para ancorar o pedido — conversas novas e vazias não têm como ser preenchidas.\n\nA resposta só confirma que o pedido foi enviado; o histórico chega de forma assíncrona como eventos `message` (e cai no store) em segundos a minutos, dependendo do telefone estar acordado. **Escopo:** `messages:read`.",
    },
    ("/instances/{id}/groups", "post"): {
        "summary": "Criar grupo",
        "description": "Cria um grupo WhatsApp com a instância como admin e retorna o JID (`...@g.us`). Participantes precisam ser usuários WhatsApp; números desconhecidos são descartados silenciosamente pelo servidor. **Escopo:** `groups:write`.",
    },
    ("/instances/{id}/groups/{jid}/members", "get"): {
        "summary": "Listar membros do grupo",
        "description": "Consulta no WhatsApp a lista atual de participantes de um grupo (dado vivo do servidor, não o cache local). **Escopo:** `messages:read`.",
    },
    ("/instances/{id}/groups/{jid}/subject", "patch"): {
        "summary": "Mudar assunto do grupo",
        "description": "Renomeia um grupo. A instância precisa ser membro com permissão para editar o assunto (admin em grupos restritos). **Escopo:** `groups:write`.",
    },
    ("/instances/{id}/events", "get"): {
        "summary": "Assinar eventos ao vivo (SSE)",
        "description": "Stream Server-Sent Events de tudo que acontece na instância: `qr`, `pair_success`, `connected`, `disconnected`, `logged_out`, `message`, `receipt`, `chatstate` etc.\n\nCada evento SSE é nomeado pelo tipo e o `data` é um objeto JSON com ao menos `event`, `instance`, `ts` mais campos específicos (`chat`, remetente, payloads de mensagem). Os query params `chat`/`events` filtram no servidor.\n\n```bash\ncurl -N -H \"Authorization: Bearer $TOKEN\" \\\n  \"localhost:8080/instances/store-1/events?events=message,receipt\"\n```\n\n**Escopo:** `events:subscribe`.",
    },
    ("/instances/{id}/webhook/test", "post"): {
        "summary": "Disparar entrega de teste do webhook",
        "description": "Entrega um evento sintético `test` no webhook configurado **uma vez** (sem retentativa) e reporta o resultado — útil para validar URL, firewall e verificação de assinatura. Assinado exatamente como as entregas reais quando `webhook_secret` está configurado. **Escopo:** `events:subscribe`.",
    },
}

# casamento exato EN -> PT para strings menores (schemas, params, responses)
STR_PT = {
    # parâmetros e responses comuns
    "Instance id": "Id da instância",
    "Instance not found": "Instância não encontrada",
    "maximum entries (default 100, max 1000)": "máximo de entradas (padrão 100, máx 1000)",
    # TokenRequest/Response
    "Must be `client_credentials`.": "Deve ser `client_credentials`.",
    "OAuth client id issued by `POST /admin/clients` (or the bootstrap admin).": "Id de cliente OAuth emitido por `POST /admin/clients` (ou o admin de bootstrap).",
    "Client secret shown once at creation time.": "Segredo do cliente exibido uma única vez na criação.",
    "HS256 JWT. Send as `Authorization: Bearer <token>`.": "JWT HS256. Envie como `Authorization: Bearer <token>`.",
    "Always `Bearer`.": "Sempre `Bearer`.",
    "Token lifetime in seconds (`PULSO_TOKEN_TTL_SECS`, default 900).": "Vida útil do token em segundos (`PULSO_TOKEN_TTL_SECS`, padrão 900).",
    # CreateClient/CreateApiKey
    "Human-readable label (audit trail).": "Rótulo legível (trilha de auditoria).",
    "Granted scopes. Empty means **no scopes** (safe default). Valid values:\n`admin`, `instances:read`, `instances:write`, `messages:send`,\n`messages:read`, `groups:write`, `events:subscribe`.": "Escopos concedidos. Vazio significa **nenhum escopo** (padrão seguro). Valores válidos:\n`admin`, `instances:read`, `instances:write`, `messages:send`,\n`messages:read`, `groups:write`, `events:subscribe`.",
    "Instance allowlist. Empty or `[\"*\"]` means every instance.": "Lista de instâncias permitidas. Vazio ou `[\"*\"]` significa todas.",
    "Optional fixed credentials (both or neither). When omitted a random\npair is generated and returned once.": "Credenciais fixas opcionais (ambas ou nenhuma). Omitidas, um par aleatório\ne gerado e retornado uma única vez.",
    "Granted scopes (same vocabulary as OAuth clients).": "Escopos concedidos (mesmo vocabulário dos clientes OAuth).",
    "Optional expiry as unix epoch seconds. Expired keys are rejected with 401.": "Expiração opcional em unix epoch (segundos). Chaves expiradas são rejeitadas com 401.",
    # CreateInstance/UpdateInstance
    "`[a-z0-9_-]{2,48}` — becomes the directory name under\n`$PULSO_DATA_DIR/instances/`. Omitted = generated (`i_<hex>`).": "`[a-z0-9_-]{2,48}` — vira o nome do diretório em\n`$PULSO_DATA_DIR/instances/`. Omitido = gerado (`i_<hex>`).",
    "http(s) endpoint that receives instance events.": "Endpoint http(s) que recebe os eventos da instância.",
    "HMAC-SHA256 secret used to sign webhook deliveries. Never returned by the API.": "Segredo HMAC-SHA256 usado para assinar as entregas de webhook. Nunca retornado pela API.",
    "Event names the webhook receives (empty = all). E.g. `[\"message\", \"receipt\"]`.": "Nomes de eventos que o webhook recebe (vazio = todos). Ex.: `[\"message\", \"receipt\"]`.",
    "Connect to WhatsApp right after creation (starts pairing when unpaired).": "Conectar no WhatsApp logo após a criação (inicia o pareamento quando não pareada).",
    "Absent = unchanged; `null` = clear the webhook.": "Ausente = inalterado; `null` = remove o webhook.",
    "Absent = unchanged; `null` = stop signing deliveries.": "Ausente = inalterado; `null` = para de assinar as entregas.",
    "Absent = unchanged. Empty array = receive all events.": "Ausente = inalterado. Array vazio = receber todos os eventos.",
    "Absent = unchanged.": "Ausente = inalterado.",
    # SendText/SendMedia/React/Edit/Revoke
    "Bare digits (`5511999999999`), full JID (`...@s.whatsapp.net`) or group (`...@g.us`).": "Dígitos puros (`5511999999999`), JID completo (`...@s.whatsapp.net`) ou grupo (`...@g.us`).",
    "UTF-8 text body.": "Corpo do texto em UTF-8.",
    "Stanza id of the message being replied to (quoted reply).": "Stanza id da mensagem respondida (reply citado).",
    "Same JID rules as text messages.": "Mesmas regras de JID das mensagens de texto.",
    "`image` | `video` | `audio` | `ptt` (voice note) | `document` | `sticker` (webp).": "`image` | `video` | `audio` | `ptt` (mensagem de voz) | `document` | `sticker` (webp).",
    "Media bytes in base64 (alternative to `url`). Max 64 MB after decoding.": "Bytes da mídia em base64 (alternativa a `url`). Máx 64 MB depois de decodificado.",
    "http(s) URL the server downloads the media from (alternative to `base64`).": "URL http(s) de onde o servidor baixa a mídia (alternativa a `base64`).",
    "Inferred from `filename` extension when absent.": "Inferido da extensão de `filename` quando ausente.",
    "Caption shown below the media (not used by `sticker`/`ptt`).": "Legenda exibida abaixo da mídia (não usada por `sticker`/`ptt`).",
    "File name for `document` kind; also feeds mimetype inference.": "Nome do arquivo para o tipo `document`; também alimenta a inferência de mimetype.",
    "Chat where the target message lives.": "Conversa onde está a mensagem alvo.",
    "Stanza id of the message to react to.": "Stanza id da mensagem que receberá a reação.",
    "Single emoji. Empty string removes the reaction.": "Um único emoji. String vazia remove a reação.",
    "In groups: author of the original message (defaults to the chat itself for DMs).": "Em grupos: autor da mensagem original (padrão: a própria conversa em DMs).",
    "Whether the target message was sent by this instance (default true).": "Se a mensagem alvo foi enviada por esta instância (padrão true).",
    "Stanza id of **your own** message to edit.": "Stanza id da **sua própria** mensagem a editar.",
    "Replacement text.": "Texto substituto.",
    "Stanza id of the message to delete for everyone.": "Stanza id da mensagem a apagar para todos.",
    "Must be true — only own messages can be revoked (kept for forward compatibility).": "Deve ser true — só mensagens próprias podem ser revogadas (mantido para compatibilidade futura).",
    # queries
    "Page size (default 50, max 500).": "Tamanho da página (padrão 50, máx 500).",
    "Unix epoch — only messages older than this (pagination cursor).": "Unix epoch — só mensagens mais antigas que isso (cursor de paginação).",
    "FTS5 query text (`word`, `\"exact phrase\"`, `foo AND bar`).": "Texto de busca FTS5 (`palavra`, `\"frase exata\"`, `foo AND bar`).",
    "Restrict the search to one chat JID.": "Restringe a busca a um único JID de conversa.",
    "Max results (default 20, max 200).": "Máximo de resultados (padrão 20, máx 200).",
    "Only events whose `chat` field matches this JID.": "Só eventos cujo campo `chat` casa com este JID.",
    "CSV of event names (`message,receipt,...`). Empty = all events.": "CSV de nomes de eventos (`message,receipt,...`). Vazio = todos.",
    # grupos
    "Group title shown to all members.": "Título do grupo exibido a todos os membros.",
    "Participant JIDs or bare numbers. Numbers are canonicalized server-side.": "JIDs ou números puros dos participantes. Números são canonizados no servidor.",
    "New group title.": "Novo título do grupo.",
    # params de path comuns
    "Chat JID (`...@s.whatsapp.net` or `...@g.us`)": "JID da conversa (`...@s.whatsapp.net` ou `...@g.us`)",
    "Chat JID": "JID da conversa",
    "Group JID (`...@g.us`)": "JID do grupo (`...@g.us`)",
    "Client id": "Id do cliente",
    "API key id (the `pk_<id>` part)": "Id da API key (a parte `pk_<id>`)",
    # responses
    "Token issued": "Token emitido",
    "Invalid payload or wrong `grant_type`": "Payload inválido ou `grant_type` errado",
    "Invalid or revoked credentials": "Credenciais inválidas ou revogadas",
    "Too many failed attempts for this client_id — retry after 5 minutes": "Tentativas demais para este client_id — tente de novo em 5 minutos",
    "Client created; secret shown exactly once": "Cliente criado; segredo exibido uma única vez",
    "Unknown scope or mismatched fixed credentials": "Escopo desconhecido ou credenciais fixas incompletas",
    "Missing `admin` scope": "Escopo `admin` ausente",
    "OAuth clients": "Clientes OAuth",
    "Client revoked": "Cliente revogado",
    "Client not found or already revoked": "Cliente não encontrado ou já revogado",
    "API key created; secret shown exactly once": "API key criada; segredo exibido uma única vez",
    "Unknown scope or past `expires_at`": "Escopo desconhecido ou `expires_at` no passado",
    "API keys": "API keys",
    "API key revoked": "API key revogada",
    "Key not found or already revoked": "Chave não encontrada ou já revogada",
    "Audit trail entries": "Entradas da trilha de auditoria",
    "Instance created": "Instância criada",
    "Invalid id or webhook_url": "Id ou webhook_url inválido",
    "Missing scope or instance not allowed": "Escopo ausente ou instância não permitida",
    "Id already exists": "Id já existe",
    "Instances visible to the credential": "Instâncias visíveis à credencial",
    "Instance details": "Detalhes da instância",
    "Instance updated": "Instância atualizada",
    "Instance removed (directory erased)": "Instância removida (diretório apagado)",
    "Current QR (expires in ~20s)": "QR atual (expira em ~20s)",
    "Instance is not in pairing state": "Instância não está em estado de pareamento",
    "Connection started in background": "Conexão iniciada em background",
    "Disconnected": "Desconectada",
    "Session wiped — pair again": "Sessão apagada — pareie de novo",
    "Message sent; returns the stanza id": "Mensagem enviada; devolve o stanza id",
    "Invalid JID": "JID inválido",
    "Instance not connected/paired": "Instância não conectada/pareada",
    "WhatsApp upstream error": "Erro no upstream do WhatsApp",
    "Media sent; returns the stanza id": "Mídia enviada; devolve o stanza id",
    "Invalid kind/base64/url, or media over 64 MB": "Kind/base64/url inválido, ou mídia acima de 64 MB",
    "Reaction sent": "Reação enviada",
    "Edit sent": "Edição enviada",
    "Revocation sent": "Revogação enviada",
    "Chats ordered by pin/recency": "Conversas ordenadas por fixação/recência",
    "Chat messages, newest first": "Mensagens da conversa, mais novas primeiro",
    "Matching messages": "Mensagens encontradas",
    "On-demand history sync requested": "Sincronização de histórico sob demanda solicitada",
    "Chat has no anchor message": "Conversa sem mensagem âncora",
    "Group created; returns the JID": "Grupo criado; devolve o JID",
    "Group participants": "Participantes do grupo",
    "Subject changed": "Assunto alterado",
    "SSE stream of instance events": "Stream SSE de eventos da instância",
    "Test delivery result": "Resultado da entrega de teste",
    "Instance has no webhook_url configured": "Instância sem webhook_url configurado",
}


def translate_strings(node, stats):
    """Substitui recursivamente strings que casam exatamente com STR_PT."""
    if isinstance(node, dict):
        for k, v in node.items():
            node[k] = translate_strings(v, stats)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            node[i] = translate_strings(v, stats)
    elif isinstance(node, str) and node in STR_PT:
        stats["exact"] += 1
        return STR_PT[node]
    return node


def main():
    src, dst = sys.argv[1], sys.argv[2]
    doc = json.load(open(src, encoding="utf-8"))
    stats = {"ops": 0, "exact": 0, "missing_ops": []}

    # info + tags
    doc["info"]["description"] = INFO_PT
    for tag in doc.get("tags", []):
        if tag["name"] in TAGS_PT:
            tag["description"] = TAGS_PT[tag["name"]]

    # operations por caminho
    for (path, method), tr in OPS_PT.items():
        op = doc["paths"].get(path, {}).get(method)
        if op is None:
            stats["missing_ops"].append(f"{method} {path}")
            continue
        op["summary"] = tr["summary"]
        op["description"] = tr["description"]
        stats["ops"] += 1

    # passada recursiva por casamento exato
    doc = translate_strings(doc, stats)

    json.dump(doc, open(dst, "w", encoding="utf-8"), ensure_ascii=False, indent=None)
    print(f"pt-BR: {stats['ops']} operações, {stats['exact']} strings exatas traduzidas")
    if stats["missing_ops"]:
        print("AVISO — operações sem spec:", ", ".join(stats["missing_ops"]), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()

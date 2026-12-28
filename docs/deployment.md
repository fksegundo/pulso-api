# Deploy

## Docker

```dockerfile
# imagem: rust:1.95-bookworm -> debian:bookworm-slim, volume /data
docker compose up -d
```

`/data` é um volume nomeado: contém `auth.db`, `jwt.key` e
`instances/<id>/` (sessões). **Sem esse volume cada restart pareia de
novo.** SQLite roda em WAL — backup consistente só com o processo parado
(`sqlite3 auth.db ".backup backup.db"` ou copie db+wal+shm juntos).

Variáveis no `docker-compose.yml`: `PULSO_BIND`, `PULSO_DATA_DIR=/data`,
`PULSO_JWT_SECRET`, `PULSO_ADMIN_CLIENT_ID`, `PULSO_ADMIN_CLIENT_SECRET`,
`PULSO_ADMIN_UI`.

ffmpeg/ffprobe são dependências opcionais de mídia (thumbnails de vídeo);
a imagem slim não os instala — adicione se precisar.

## Painel admin

`PULSO_ADMIN_UI=true` monta `/ui` (SPA embutida no binário — sem Node em
produção). Login com um client OAuth de escopo `admin`; o token vive só em
memória no browser. Com a flag ausente `/ui` responde 404.

## OpenAPI

`GET /openapi.json` no runtime; `GET /docs` abre o Scalar. CI exporta o
schema sem subir o servidor:

```bash
pulso-api --dump-openapi > docs/openapi.json
```

O workflow `pages.yml` faz exatamente isso e publica `docs/` no GitHub
Pages — landing bilíngue na raiz e referência da API (Scalar) em `/api/`,
com spec em inglês e português.

## Tag do core

`Cargo.toml` consome `core-v0.2.1`, que inclui o fix do disconnect —
sem ele `POST /instances/{id}/disconnect` reconectava sozinho ~3s depois.
Em desenvolvimento, `.cargo/config.toml` (patch para `../Rustzap`)
substitui o fetch da tag pelo checkout local.

## Segurança em produção

Checklist do que a aplicação já faz — e do que é responsabilidade de
quem opera:

**Embutido no binário**

- Segredos de clientes em Argon2id, API keys em SHA-256 (alta entropia),
  comparação em tempo constante; verificação de cliente inexistente gasta
  tempo equivalente (não revela ids válidos).
- `/oauth/token` com throttle de falhas por `client_id` (10 falhas/5min →
  429) e auditoria de falhas e bloqueios — sem segredos na trilha.
- QR de pareamento exige `instances:write`: quem segura o QR controla o
  pareamento, então leitura simples não basta.
- Respostas levam `X-Content-Type-Options: nosniff`, `X-Frame-Options:
  DENY` e `Referrer-Policy: no-referrer`.
- `jwt.key` nasce com permissão 0600; sessões por instância isoladas com
  `flock` (dois processos nunca compartilham uma conta).
- Ids de instância restritos a `[a-z0-9_-]{2,48}` (sem path traversal) e
  ids de cliente fixos a `[a-zA-Z0-9._-]{2,64}`.

**Do operador**

- **TLS no proxy reverso** (nginx/caddy/traefik) — o binário fala HTTP
  puro. Exponha atrás de HTTPS e faça rate limit por IP no proxy para
  `/oauth/token`.
- **Rotacione o bootstrap**: se o segredo inicial foi parar em log de
  container, revogue o cliente `admin` e crie outro — o bootstrap não se
  repete com a tabela populada.
- **SSRF é um poder da API, trate como tal**: webhooks e mídia por URL
  (`messages/media` com `url`) fazem o servidor sair buscando endereços
  que o dono da credencial escolher. Em cloud, restrinja egress por
  firewall/rede (metadata `169.254.169.254`, redes internas) ou não
  distribua credenciais com `instances:write`/`messages:send` para quem
  não deve alcançar esses destinos.
- **CORS é permissivo** de propósito (API pensada para consumo direto de
  browsers com Bearer explícito). Não há cookies nem sessão de browser —
  não existe CSRF —, mas qualquer origem pode chamar a API se tiver a
  credencial, então proteja os segredos, não a origem.
- O volume `/data` contém chaves de sessão e segredos de webhook: trate
  backup como material sensível (mesmo nível de senha).

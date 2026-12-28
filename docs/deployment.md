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
Pages — `docs/index.html` é um portal com viewer Scalar.

## Tag do core

`Cargo.toml` consome `core-v0.2.1`, que inclui o fix do disconnect —
sem ele `POST /instances/{id}/disconnect` reconectava sozinho ~3s depois.
Em desenvolvimento, `.cargo/config.toml` (patch para `../Rustzap`)
substitui o fetch da tag pelo checkout local.

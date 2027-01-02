//! Testes de API: auth, instâncias, webhooks, openapi e painel.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use http_body_util::BodyExt;
use pulso_api::auth::routes::bootstrap_admin;
use pulso_api::{build_router, config::Config, db::Db, AppState};
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

fn test_state(admin_ui: bool) -> (AppState, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir_all(dir.path().join("instances")).expect("mkdir");
    let config = Config {
        bind: "127.0.0.1:0".into(),
        data_dir: dir.path().to_path_buf(),
        jwt_secret: b"segredo-de-teste-com-32-bytes-minimo".to_vec(),
        token_ttl_secs: 900,
        admin_ui,
        bootstrap_client_id: None,
        bootstrap_client_secret: None,
        cors_origins: Vec::new(),
        allow_private_urls: true,
        log_json: false,
        tg_api_id: None,
        tg_api_hash: None,
    };
    let db = Db::open(&dir.path().join("auth.db")).expect("auth.db");
    bootstrap_admin(&db, Some("admin"), Some("s3cr3t-test-1234")).expect("bootstrap");
    (AppState::new(config, db), dir)
}

fn req(
    method: &str,
    path: &str,
    body: Option<Value>,
    token: Option<&str>,
) -> axum::http::Request<axum::body::Body> {
    let mut b = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json");
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    b.body(axum::body::Body::from(
        body.map(|v| v.to_string()).unwrap_or_default(),
    ))
    .expect("request")
}

async fn call(app: &axum::Router, request: axum::http::Request<axum::body::Body>) -> (u16, Value) {
    let resp = app.clone().oneshot(request).await.expect("response");
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let j = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, j)
}

async fn token_for(state: &AppState, app: &axum::Router, id: &str, secret: &str) -> String {
    let (st, j) = call(
        app,
        req(
            "POST",
            "/oauth/token",
            Some(json!({"grant_type": "client_credentials", "client_id": id, "client_secret": secret})),
            None,
        ),
    )
    .await;
    assert_eq!(st, 200, "token: {j}");
    let _ = state;
    j["access_token"].as_str().expect("token").to_string()
}

#[tokio::test]
async fn oauth_emite_e_rejeita() {
    let (state, _d) = test_state(false);
    let app = build_router(state);
    // segredo certo emite JWT
    let (st, j) = call(
        &app,
        req(
            "POST",
            "/oauth/token",
            Some(json!({
                "grant_type": "client_credentials", "client_id": "admin", "client_secret": "s3cr3t-test-1234"
            })),
            None,
        ),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(j["token_type"], "Bearer");
    assert_eq!(j["expires_in"], 900);
    // segredo errado
    let (st, _) = call(
        &app,
        req(
            "POST",
            "/oauth/token",
            Some(json!({
                "grant_type": "client_credentials", "client_id": "admin", "client_secret": "errado"
            })),
            None,
        ),
    )
    .await;
    assert_eq!(st, 401);
    // grant_type errado
    let (st, _) = call(
        &app,
        req(
            "POST",
            "/oauth/token",
            Some(json!({
                "grant_type": "password", "client_id": "admin", "client_secret": "s3cr3t-test-1234"
            })),
            None,
        ),
    )
    .await;
    assert_eq!(st, 400);
}

#[tokio::test]
async fn revogacao_de_jwt_imediata() {
    let (state, _d) = test_state(false);
    let app = build_router(state.clone());
    let admin = token_for(&state, &app, "admin", "s3cr3t-test-1234").await;
    // cria segundo cliente e obtém token dele
    let (st, j) = call(
        &app,
        req(
            "POST",
            "/admin/clients",
            Some(json!({
                "name": "bot", "scopes": ["instances:read"], "instances": ["*"]
            })),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 200, "{j}");
    let cid = j["id"].as_str().unwrap().to_string();
    let csec = j["secret"].as_str().unwrap().to_string();
    let tok2 = token_for(&state, &app, &cid, &csec).await;
    assert_eq!(
        call(&app, req("GET", "/instances", None, Some(&tok2)))
            .await
            .0,
        200
    );
    // revoga: o JWT ainda válido para de valer na hora
    let (st, _) = call(
        &app,
        req(
            "DELETE",
            &format!("/admin/clients/{cid}"),
            None,
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        call(&app, req("GET", "/instances", None, Some(&tok2)))
            .await
            .0,
        401
    );
}

#[tokio::test]
async fn api_key_escopos_e_expiracao() {
    let (state, _d) = test_state(false);
    let app = build_router(state.clone());
    let admin = token_for(&state, &app, "admin", "s3cr3t-test-1234").await;

    // cria uma instância alvo e uma restrita
    for id in ["alvo1", "outra2"] {
        let (st, j) = call(
            &app,
            req(
                "POST",
                "/instances",
                Some(json!({"id": id, "auto_connect": false})),
                Some(&admin),
            ),
        )
        .await;
        assert_eq!(st, 200, "{j}");
    }
    // key com escopo messages:read restrita a alvo1
    let (st, j) = call(
        &app,
        req(
            "POST",
            "/admin/api-keys",
            Some(json!({
                "name": "leitor", "scopes": ["messages:read"], "instances": ["alvo1"]
            })),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 200, "{j}");
    let key = j["key"].as_str().unwrap().to_string();

    // header X-API-Key funciona
    let r = axum::http::Request::builder()
        .method("GET")
        .uri("/instances/alvo1/chats")
        .header("x-api-key", &key)
        .body(axum::body::Body::empty())
        .unwrap();
    assert_eq!(call(&app, r).await.0, 200);

    // escopo negado: messages:send não cobre instances:write
    let (st, _) = call(
        &app,
        req("POST", "/instances/alvo1/disconnect", None, Some(&key)),
    )
    .await;
    assert_eq!(st, 403);

    // instância fora do allowed_instances
    let (st, _) = call(
        &app,
        req("GET", "/instances/outra2/chats", None, Some(&key)),
    )
    .await;
    assert_eq!(st, 403);

    // expirada: cria key já vencida direto no banco
    let (_, expired_key) = state
        .db
        .create_api_key("vencida", &["messages:read".into()], &["*".into()], Some(1))
        .expect("key");
    let (st, _) = call(
        &app,
        req("GET", "/instances/alvo1/chats", None, Some(&expired_key)),
    )
    .await;
    assert_eq!(st, 401);
}

#[tokio::test]
async fn instancias_crud_e_isolamento() {
    let (state, dir) = test_state(false);
    let app = build_router(state.clone());
    let admin = token_for(&state, &app, "admin", "s3cr3t-test-1234").await;

    // id inválido (path traversal e chars)
    for bad in ["../x", "A", "com espaço", "x"] {
        let (st, _) = call(
            &app,
            req(
                "POST",
                "/instances",
                Some(json!({"id": bad, "auto_connect": false})),
                Some(&admin),
            ),
        )
        .await;
        assert_eq!(st, 400, "id {bad:?} devia falhar");
    }

    let (st, j) = call(
        &app,
        req(
            "POST",
            "/instances",
            Some(json!({"id": "loja-1", "auto_connect": false})),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 200, "{j}");
    assert_eq!(j["state"], "disconnected");
    assert!(
        dir.path().join("instances/loja-1/session.db").exists(),
        "session.db isolado não foi criado"
    );

    // duplicado -> 409
    let (st, _) = call(
        &app,
        req(
            "POST",
            "/instances",
            Some(json!({"id": "loja-1", "auto_connect": false})),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 409);

    // lista + detalhe
    assert_eq!(
        call(&app, req("GET", "/instances", None, Some(&admin)))
            .await
            .0,
        200
    );
    let (st, j) = call(&app, req("GET", "/instances/loja-1", None, Some(&admin))).await;
    assert_eq!(st, 200);
    assert_eq!(j["paired"], false);

    // qr fora de pareamento -> 409
    let (st, _) = call(&app, req("GET", "/instances/loja-1/qr", None, Some(&admin))).await;
    assert_eq!(st, 409);

    // patch de webhook
    let (st, _) = call(
        &app,
        req(
            "PATCH",
            "/instances/loja-1",
            Some(json!({"auto_connect": false, "events": ["message"]})),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 200);

    // delete
    let (st, _) = call(&app, req("DELETE", "/instances/loja-1", None, Some(&admin))).await;
    assert_eq!(st, 200);
    assert!(!dir.path().join("instances/loja-1").exists());
}

#[tokio::test]
async fn webhook_assinatura_hmac() {
    // verificação pura da assinatura
    let body = b"{\"event\":\"test\"}".as_slice();
    let sig = pulso_api::webhook::sign("segredo", 1234, body);
    assert_eq!(sig.len(), 64);
    assert_eq!(sig, pulso_api::webhook::sign("segredo", 1234, body));
    assert_ne!(sig, pulso_api::webhook::sign("outro", 1234, body));

    // entrega ponta-a-ponta contra um receptor local
    let got = Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));
    let got2 = Arc::clone(&got);
    let recv = axum::Router::new().route(
        "/hook",
        axum::routing::post(move |h: axum::http::HeaderMap, body: String| {
            let got = Arc::clone(&got2);
            async move {
                let sig = h
                    .get("x-pulso-signature-256")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let ts = h
                    .get("x-pulso-timestamp")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                got.lock()
                    .expect("lock")
                    .push((format!("{sig}|{ts}"), body));
                "ok"
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move { axum::serve(listener, recv).await.ok() });

    let (state, _d) = test_state(false);
    let app = build_router(state.clone());
    let admin = token_for(&state, &app, "admin", "s3cr3t-test-1234").await;
    let (st, _) = call(
        &app,
        req(
            "POST",
            "/instances",
            Some(json!({
                "id": "wh1", "auto_connect": false,
                "webhook_url": format!("http://127.0.0.1:{port}/hook"),
                "webhook_secret": "segredo"
            })),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 200);
    let (st, j) = call(
        &app,
        req("POST", "/instances/wh1/webhook/test", None, Some(&admin)),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(j["delivered"], true, "{j}");
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let got = got.lock().expect("lock");
    let (hdrs, body) = got.first().expect("webhook recebido");
    let (sig, ts) = hdrs.split_once('|').expect("headers");
    let expected = pulso_api::webhook::sign("segredo", ts.parse().expect("ts"), body.as_bytes());
    assert_eq!(sig, format!("sha256={expected}"));
}

#[tokio::test]
async fn openapi_e_painel() {
    let (state, _d) = test_state(true);
    let app = build_router(state);
    let resp = app
        .clone()
        .oneshot(req("GET", "/openapi.json", None, None))
        .await
        .expect("resp");
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let doc: Value = serde_json::from_slice(&bytes).expect("json válido");
    assert!(doc["openapi"].as_str().expect("versão").starts_with("3.1"));
    assert!(doc["paths"]["/oauth/token"].is_object());
    assert!(doc["paths"]["/instances/{id}/events"].is_object());
    // painel ligado
    let resp = app
        .clone()
        .oneshot(req("GET", "/ui", None, None))
        .await
        .expect("resp");
    assert_eq!(resp.status(), 200);

    let (state2, _d2) = test_state(false);
    let app2 = build_router(state2);
    let resp = app2
        .clone()
        .oneshot(req("GET", "/ui", None, None))
        .await
        .expect("resp");
    assert_eq!(resp.status(), 404);

    // dump do documento sem subir o servidor
    let doc: Value = serde_json::from_str(&pulso_api::openapi::doc_string()).expect("dump");
    assert!(doc["paths"]["/admin/audit"].is_object());
}

#[tokio::test]
async fn token_throttle_e_auditoria_de_falhas() {
    let (state, dir) = test_state(false);
    let _ = &dir;
    let app = build_router(state.clone());
    // token admin válido antes de bloquear — para ler a auditoria depois
    let admin = token_for(&state, &app, "admin", "s3cr3t-test-1234").await;

    // falhas com segredo errado: 401 até o limite, depois 429 mesmo com o certo
    for i in 1..=10 {
        let (st, _) = call(
            &app,
            req(
                "POST",
                "/oauth/token",
                Some(json!({"grant_type":"client_credentials","client_id":"admin","client_secret":"errado"})),
                None,
            ),
        )
        .await;
        assert_eq!(st, 401, "tentativa {i} devia ser 401");
    }
    let (st, _) = call(
        &app,
        req(
            "POST",
            "/oauth/token",
            Some(json!({"grant_type":"client_credentials","client_id":"admin","client_secret":"s3cr3t-test-1234"})),
            None,
        ),
    )
    .await;
    assert_eq!(st, 429, "bloqueado mesmo com segredo certo");

    // auditoria registra as falhas (sem o segredo) e o throttle
    let (st, j) = call(
        &app,
        req("GET", "/admin/audit?limit=100", None, Some(&admin)),
    )
    .await;
    assert_eq!(st, 200);
    let rows = j.as_array().expect("audit array");
    let failed = rows
        .iter()
        .filter(|r| r["action"] == "oauth.token.failed")
        .count();
    assert_eq!(failed, 10, "10 falhas auditadas: {rows:?}");
    assert!(
        rows.iter().any(|r| r["action"] == "oauth.token.throttled"),
        "bloqueio auditado"
    );
    assert!(
        !rows.iter().any(|r| r.to_string().contains("errado")),
        "segredo nunca aparece na auditoria"
    );

    // client_id desconhecido também é estrangulado (não vaza existência)
    for _ in 0..10 {
        call(
            &app,
            req(
                "POST",
                "/oauth/token",
                Some(json!({"grant_type":"client_credentials","client_id":"cl_inexistente","client_secret":"x"})),
                None,
            ),
        )
        .await;
    }
    let (st, _) = call(
        &app,
        req(
            "POST",
            "/oauth/token",
            Some(json!({"grant_type":"client_credentials","client_id":"cl_inexistente","client_secret":"x"})),
            None,
        ),
    )
    .await;
    assert_eq!(st, 429);
}

#[tokio::test]
async fn clientes_fixos_validacao_e_conflito() {
    let (state, dir) = test_state(false);
    let _ = &dir;
    let app = build_router(state.clone());
    let admin = token_for(&state, &app, "admin", "s3cr3t-test-1234").await;

    // id fixo inválido -> 400
    for bad in ["com espaço", "com/barra", "x"] {
        let (st, _) = call(
            &app,
            req(
                "POST",
                "/admin/clients",
                Some(json!({"name":"t","client_id":bad,"client_secret":"1234567890123456"})),
                Some(&admin),
            ),
        )
        .await;
        assert_eq!(st, 400, "id fixo {bad:?} devia ser rejeitado");
    }

    // par incompleto -> 400
    let (st, _) = call(
        &app,
        req(
            "POST",
            "/admin/clients",
            Some(json!({"name":"t","client_id":"sozinho"})),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 400);

    // criado ok; duplicado -> 409
    let body = json!({"name":"erp","client_id":"erp-1","client_secret":"1234567890123456","scopes":["instances:read"]});
    let (st, _) = call(
        &app,
        req("POST", "/admin/clients", Some(body.clone()), Some(&admin)),
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = call(
        &app,
        req("POST", "/admin/clients", Some(body), Some(&admin)),
    )
    .await;
    assert_eq!(st, 409, "client_id duplicado devia ser 409");

    // bootstrap com par incompleto falha na hora
    let db2 = Db::open_memory().expect("memdb");
    let r = bootstrap_admin(&db2, Some("solo-id"), None);
    assert!(r.is_err(), "par incompleto tem que falhar");
    let r = bootstrap_admin(&db2, Some("id com espaço"), Some("1234567890123456"));
    assert!(r.is_err(), "id inválido tem que falhar");
}

#[tokio::test]
async fn qr_exige_escopo_write() {
    let (state, dir) = test_state(false);
    let _ = &dir;
    let app = build_router(state.clone());
    let admin = token_for(&state, &app, "admin", "s3cr3t-test-1234").await;
    let (st, _) = call(
        &app,
        req(
            "POST",
            "/instances",
            Some(json!({"id":"loja-qr","auto_connect":false})),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 200);

    // key somente leitura -> 403 no QR
    let (st, j) = call(
        &app,
        req(
            "POST",
            "/admin/api-keys",
            Some(json!({"name":"dash","scopes":["instances:read"]})),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 200);
    let ro_key = j["key"].as_str().expect("key").to_string();
    let (st, _) = call(
        &app,
        req("GET", "/instances/loja-qr/qr", None, Some(&ro_key)),
    )
    .await;
    assert_eq!(st, 403, "read-only não pode ver QR");

    // admin -> 409 (não está pareando), provando que passou no escopo
    let (st, _) = call(
        &app,
        req("GET", "/instances/loja-qr/qr", None, Some(&admin)),
    )
    .await;
    assert_eq!(st, 409);
}

#[tokio::test]
async fn headers_de_seguranca_presentes() {
    let (state, dir) = test_state(false);
    let _ = &dir;
    let app = build_router(state.clone());
    let resp = app
        .clone()
        .oneshot(req("GET", "/healthz", None, None))
        .await
        .expect("response");
    for (h, v) in [
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
    ] {
        assert_eq!(
            resp.headers().get(h).and_then(|x| x.to_str().ok()),
            Some(v),
            "header {h}"
        );
    }
}

#[tokio::test]
async fn headers_de_seguranca_tambem_no_painel_ui() {
    let (state, _dir) = test_state(true);
    let app = build_router(state);
    let resp = app
        .oneshot(req("GET", "/ui", None, None))
        .await
        .expect("response");
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()
            .get("x-frame-options")
            .and_then(|x| x.to_str().ok()),
        Some("DENY")
    );
    assert!(resp.headers().get("content-security-policy").is_some());
}

#[tokio::test]
async fn deletar_e_recriar_instancia_solta_flock() {
    let (state, _dir) = test_state(false);
    let app = build_router(state.clone());
    let admin = token_for(&state, &app, "admin", "s3cr3t-test-1234").await;

    let (st, _) = call(
        &app,
        req(
            "POST",
            "/instances",
            Some(json!({"id": "recicla", "auto_connect": false})),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 200);

    let (st, _) = call(
        &app,
        req("DELETE", "/instances/recicla", None, Some(&admin)),
    )
    .await;
    assert_eq!(st, 200);

    // Recriar imediatamente com o mesmo id só funciona se o ciclo de Arc foi
    // quebrado e o flock do session.db foi liberado
    let (st, _) = call(
        &app,
        req(
            "POST",
            "/instances",
            Some(json!({"id": "recicla", "auto_connect": false})),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 200);
}

#[tokio::test]
async fn patch_credenciais_readyz_metrics_e_dlq() {
    let (state, _dir) = test_state(false);
    let app = build_router(state.clone());
    let admin = token_for(&state, &app, "admin", "s3cr3t-test-1234").await;

    // readyz
    let (st, j) = call(&app, req("GET", "/readyz", None, None)).await;
    assert_eq!(st, 200);
    assert_eq!(j["ready"], true);

    // metrics exige admin
    let (st, _) = call(&app, req("GET", "/metrics", None, None)).await;
    assert_eq!(st, 401);
    let resp = app
        .clone()
        .oneshot(req("GET", "/metrics", None, Some(&admin)))
        .await
        .expect("metrics");
    assert_eq!(resp.status(), 200);
    let body = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8");
    assert!(body.contains("pulso_instances_state"));

    // criar cliente e atualizar escopos + rotacionar segredo
    let (st, c) = call(
        &app,
        req(
            "POST",
            "/admin/clients",
            Some(json!({"name": "bot", "scopes": ["instances:read"]})),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 200);
    let cid = c["id"].as_str().expect("id");
    let (st, upd) = call(
        &app,
        req(
            "PATCH",
            &format!("/admin/clients/{cid}"),
            Some(json!({"scopes": ["instances:read", "messages:send"], "rotate_secret": true})),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 200);
    let new_secret = upd["secret"].as_str().expect("rotated secret");
    let _tok = token_for(&state, &app, cid, new_secret).await;

    // webhook deliveries (vazio inicialmente)
    let (st, _) = call(
        &app,
        req(
            "POST",
            "/instances",
            Some(json!({"id": "dlq1", "auto_connect": false})),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 200);
    let (st, deliv) = call(
        &app,
        req(
            "GET",
            "/instances/dlq1/webhook/deliveries?failed=true",
            None,
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 200);
    assert!(deliv["deliveries"].is_array());
}

#[tokio::test]
async fn instancia_telegram_ciclo_de_vida() {
    let (state, dir) = test_state(false);
    let app = build_router(state.clone());
    let admin = token_for(&state, &app, "admin", "s3cr3t-test-1234").await;

    // telegram sem credenciais (nem na criação nem no servidor) -> 400
    let (st, j) = call(
        &app,
        req(
            "POST",
            "/instances",
            Some(json!({"id": "tg-1", "platform": "telegram", "auto_connect": false})),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 400, "{j}");

    // plataforma inválida -> 400
    let (st, _) = call(
        &app,
        req(
            "POST",
            "/instances",
            Some(json!({"id": "zz", "platform": "signal", "auto_connect": false})),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 400);

    // com credenciais próprias -> cria e reporta plataforma/label
    let (st, j) = call(
        &app,
        req(
            "POST",
            "/instances",
            Some(json!({
                "id": "tg-1", "platform": "telegram", "label": "Bot suporte",
                "tg_api_id": 12345, "tg_api_hash": "hash-de-teste",
                "auto_connect": false,
            })),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 200, "{j}");
    assert_eq!(j["platform"], "telegram");
    assert_eq!(j["label"], "Bot suporte");
    assert!(
        dir.path().join("instances/tg-1/session.db").exists(),
        "session.db da instância telegram não foi criado"
    );

    // rotas de auth telegram existem e rejeitam em instância whatsapp
    let (st, j) = call(
        &app,
        req(
            "POST",
            "/instances",
            Some(json!({"id": "wa-1", "auto_connect": false})),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 200, "{j}");
    assert_eq!(j["platform"], "whatsapp");
    let (st, _) = call(
        &app,
        req(
            "POST",
            "/instances/wa-1/auth/phone",
            Some(json!({"phone": "+5511999999999"})),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 400, "auth telegram em instância whatsapp devia ser 400");

    // listagem mostra as duas plataformas
    let (st, j) = call(&app, req("GET", "/instances", None, Some(&admin))).await;
    assert_eq!(st, 200);
    let plats: Vec<&str> = j
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["platform"].as_str())
        .collect();
    assert!(
        plats.contains(&"whatsapp") && plats.contains(&"telegram"),
        "{plats:?}"
    );
}

#[tokio::test]
async fn forward_valida_escopos_e_payload() {
    let (state, _d) = test_state(false);
    let app = build_router(state.clone());
    let admin = token_for(&state, &app, "admin", "s3cr3t-test-1234").await;

    for id in ["orig", "dest"] {
        let (st, j) = call(
            &app,
            req(
                "POST",
                "/instances",
                Some(json!({"id": id, "auto_connect": false})),
                Some(&admin),
            ),
        )
        .await;
        assert_eq!(st, 200, "{j}");
    }

    // payload vazio -> 400
    let (st, _) = call(
        &app,
        req(
            "POST",
            "/instances/orig/messages/forward",
            Some(json!({"msg_ids": [], "to_chat": "5511999999999"})),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 400);

    // destino inexistente -> 404
    let (st, _) = call(
        &app,
        req(
            "POST",
            "/instances/orig/messages/forward",
            Some(json!({"msg_ids": ["X"], "to_instance": "naoexiste", "to_chat": "5511999999999"})),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 404);

    // credencial só com messages:send não encaminha — exige read+send
    let (st, _) = call(
        &app,
        req(
            "POST",
            "/admin/clients",
            Some(json!({
                "name": "so-send", "client_id": "so-send", "client_secret": "segredo-forte-123",
                "scopes": ["messages:send"], "instances": ["orig", "dest"],
            })),
            Some(&admin),
        ),
    )
    .await;
    assert!(st == 200 || st == 201);
    let limited = token_for(&state, &app, "so-send", "segredo-forte-123").await;
    let (st, _) = call(
        &app,
        req(
            "POST",
            "/instances/orig/messages/forward",
            Some(json!({"msg_ids": ["X"], "to_chat": "5511999999999"})),
            Some(&limited),
        ),
    )
    .await;
    assert_eq!(st, 403, "sem messages:read devia ser 403");

    // sem acesso à instância de destino -> 403 mesmo com escopos
    let (st, _) = call(
        &app,
        req(
            "POST",
            "/admin/clients",
            Some(json!({
                "name": "sem-dest", "client_id": "sem-dest", "client_secret": "segredo-forte-123",
                "scopes": ["messages:send", "messages:read"], "instances": ["orig"],
            })),
            Some(&admin),
        ),
    )
    .await;
    assert!(st == 200 || st == 201);
    let limited = token_for(&state, &app, "sem-dest", "segredo-forte-123").await;
    let (st, _) = call(
        &app,
        req(
            "POST",
            "/instances/orig/messages/forward",
            Some(json!({"msg_ids": ["X"], "to_instance": "dest", "to_chat": "5511999999999"})),
            Some(&limited),
        ),
    )
    .await;
    assert_eq!(st, 403, "sem acesso à instância destino devia ser 403");
}

#[tokio::test]
async fn rotas_unificadas_agregam_instancias() {
    let (state, _d) = test_state(false);
    let app = build_router(state.clone());
    let admin = token_for(&state, &app, "admin", "s3cr3t-test-1234").await;

    for id in ["uni-1", "uni-2"] {
        let (st, _) = call(
            &app,
            req(
                "POST",
                "/instances",
                Some(json!({"id": id, "auto_connect": false})),
                Some(&admin),
            ),
        )
        .await;
        assert_eq!(st, 200);
    }

    // /chats agrega as duas instâncias (vazias, mas shape correto)
    let (st, j) = call(&app, req("GET", "/chats", None, Some(&admin))).await;
    assert_eq!(st, 200, "{j}");
    assert!(j["chats"].is_array());

    // busca global exige query válida
    let (st, j) = call(
        &app,
        req("GET", "/messages/search?q=teste", None, Some(&admin)),
    )
    .await;
    assert_eq!(st, 200, "{j}");
    assert!(j["messages"].is_array());

    // credencial restrita a uma instância não vê a outra no agregado
    let (st, _) = call(
        &app,
        req(
            "POST",
            "/admin/clients",
            Some(json!({
                "name": "uni-ltd", "client_id": "uni-ltd", "client_secret": "segredo-forte-123",
                "scopes": ["messages:read"], "instances": ["uni-1"],
            })),
            Some(&admin),
        ),
    )
    .await;
    assert!(st == 200 || st == 201);
    let limited = token_for(&state, &app, "uni-ltd", "segredo-forte-123").await;
    let (st, _) = call(&app, req("GET", "/chats", None, Some(&limited))).await;
    assert_eq!(st, 200);
}

#[tokio::test]
async fn pin_mute_read_only_galeria_e_filtro_multi_provider() {
    let (state, _d) = test_state(false);
    let app = build_router(state.clone());
    let admin = token_for(&state, &app, "admin", "s3cr3t-test-1234").await;

    // cria uma instância whatsapp e uma telegram
    let (st, _) = call(
        &app,
        req(
            "POST",
            "/instances",
            Some(json!({"id": "wa-mp", "platform": "whatsapp", "auto_connect": false})),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = call(
        &app,
        req(
            "POST",
            "/instances",
            Some(json!({
                "id": "tg-mp", "platform": "telegram",
                "tg_api_id": 12345, "tg_api_hash": "hash-teste",
                "auto_connect": false,
            })),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 200);

    let wa_handle = state.manager.get("wa-mp").unwrap();
    let tg_handle = state.manager.get("tg-mp").unwrap();

    // semeia conversa comum, canal read_only e mídia no whatsapp
    wa_handle
        .store
        .upsert_chat("5511999999999@s.whatsapp.net", Some("Contato WA"), 100)
        .unwrap();
    wa_handle
        .store
        .upsert_chat("12345@newsletter", Some("Canal RO"), 200)
        .unwrap();
    wa_handle
        .store
        .set_chat_read_only("12345@newsletter", true)
        .unwrap();
    wa_handle
        .store
        .insert_message(&rz_store::StoredMessage {
            chat_jid: "5511999999999@s.whatsapp.net".into(),
            msg_id: "img1".into(),
            sender: "5511999999999@s.whatsapp.net".into(),
            ts: 150,
            from_me: false,
            kind: "image".into(),
            body: Some("banner promo".into()),
            raw: None,
            media_path: None,
            status: "received".into(),
            quoted_id: None,
            quoted_body: None,
            reactions: None,
        })
        .unwrap();

    // semeia conversa e menção no telegram
    tg_handle
        .store
        .upsert_chat("tg:user:42", Some("Contato TG"), 300)
        .unwrap();
    tg_handle
        .store
        .insert_message(&rz_store::StoredMessage {
            chat_jid: "tg:user:42".into(),
            msg_id: "1".into(),
            sender: "tg:user:42".into(),
            ts: 300,
            from_me: false,
            kind: "text".into(),
            body: Some("oi @alguem".into()),
            raw: None,
            media_path: None,
            status: "received".into(),
            quoted_id: None,
            quoted_body: None,
            reactions: None,
        })
        .unwrap();
    tg_handle
        .store
        .kv_set("tg:mentions:tg:user:42:1", br#"[[3,7,"tg:user:99"]]"#)
        .unwrap();

    // PATCH pin e mute
    let (st, j) = call(
        &app,
        req(
            "PATCH",
            "/instances/wa-mp/chats/5511999999999@s.whatsapp.net/pin",
            Some(json!({"pinned": true})),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 200, "{j}");
    assert_eq!(j["pinned"], true);

    let (st, j) = call(
        &app,
        req(
            "PATCH",
            "/instances/wa-mp/chats/5511999999999@s.whatsapp.net/mute",
            Some(json!({"mute_until": 9999999999i64})),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 200, "{j}");

    // GET /instances/{id}/chats retorna pinned, mute_until e read_only
    let (st, j) = call(
        &app,
        req("GET", "/instances/wa-mp/chats", None, Some(&admin)),
    )
    .await;
    assert_eq!(st, 200);
    let wa_chats = j["chats"].as_array().unwrap();
    assert_eq!(wa_chats[0]["jid"], "5511999999999@s.whatsapp.net");
    assert_eq!(wa_chats[0]["pinned"], true);
    assert_eq!(wa_chats[0]["mute_until"], 9999999999i64);
    assert_eq!(wa_chats[0]["read_only"], false);
    assert_eq!(wa_chats[1]["jid"], "12345@newsletter");
    assert_eq!(wa_chats[1]["read_only"], true);

    // GET /chats?platform=telegram filtra apenas telegram
    let (st, j) = call(
        &app,
        req("GET", "/chats?platform=telegram", None, Some(&admin)),
    )
    .await;
    assert_eq!(st, 200);
    let tg_chats = j["chats"].as_array().unwrap();
    assert_eq!(tg_chats.len(), 1);
    assert_eq!(tg_chats[0]["platform"], "telegram");

    // GET /chats global coloca pinned primeiro
    let (st, j) = call(&app, req("GET", "/chats", None, Some(&admin))).await;
    assert_eq!(st, 200);
    let all_chats = j["chats"].as_array().unwrap();
    assert_eq!(all_chats[0]["jid"], "5511999999999@s.whatsapp.net");
    assert_eq!(all_chats[0]["pinned"], true);

    // GET /instances/{id}/chats/{jid}/messages expõe mentions do telegram
    let (st, j) = call(
        &app,
        req(
            "GET",
            "/instances/tg-mp/chats/tg:user:42/messages",
            None,
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(j["messages"][0]["mentions"], json!(["tg:user:99"]));

    // GET /instances/{id}/chats/{jid}/media filtra por kind
    let (st, j) = call(
        &app,
        req(
            "GET",
            "/instances/wa-mp/chats/5511999999999@s.whatsapp.net/media?kind=image",
            None,
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(j["media"].as_array().unwrap().len(), 1);
    let (st, j) = call(
        &app,
        req(
            "GET",
            "/instances/wa-mp/chats/5511999999999@s.whatsapp.net/media?kind=video",
            None,
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(j["media"].as_array().unwrap().len(), 0);

    // envio para canal read_only retorna 422
    let (st, _) = call(
        &app,
        req(
            "POST",
            "/instances/wa-mp/messages/text",
            Some(json!({"to": "12345@newsletter", "text": "bloqueado"})),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 422, "envio em canal read_only deve retornar 422");

    // forward para canal read_only retorna 422
    let (st, _) = call(
        &app,
        req(
            "POST",
            "/instances/tg-mp/messages/forward",
            Some(json!({
                "msg_ids": ["1"],
                "from_chat": "tg:user:42",
                "to_instance": "wa-mp",
                "to_chat": "12345@newsletter",
            })),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(st, 422, "forward para canal read_only deve retornar 422");
}

#[tokio::test]
async fn sse_global_exige_escopo_e_valida_plataforma() {
    let (state, _d) = test_state(false);
    let app = build_router(state.clone());
    let admin = token_for(&state, &app, "admin", "s3cr3t-test-1234").await;

    // sem credencial -> 401
    let (st, _) = call(&app, req("GET", "/events", None, None)).await;
    assert_eq!(st, 401);

    // platform inválida -> 400
    let (st, _) = call(
        &app,
        req("GET", "/events?platform=signal", None, Some(&admin)),
    )
    .await;
    assert_eq!(st, 400);

    // com credencial admin e plataforma válida -> 200 text/event-stream
    let resp = app
        .clone()
        .oneshot(req("GET", "/events?platform=whatsapp", None, Some(&admin)))
        .await
        .expect("sse resp");
    assert_eq!(resp.status(), 200);
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(ct.contains("text/event-stream"), "content-type: {ct}");
}

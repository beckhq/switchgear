//! Auth gates on every surface, and the embedded console.

use super::*;
use crate::build_hub_router;

fn app(cliproxy: bool) -> (Router, String, String, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FileStore::open_or_init(dir.path(), "hub-auth").unwrap());
    let client = store
        .mint_client_key("c")
        .unwrap()
        .expose_secret()
        .to_string();
    let mgmt = store.key_ring().management_key.expose_secret().to_string();
    let mut config = SwitchgearConfig::default();
    config.cluster.node_id = "hub-auth".into();
    config.compat.cliproxy = cliproxy;
    let state = hub(config, store, "http://127.0.0.1:9", None);
    (build_hub_router(state), client, mgmt, dir)
}

#[tokio::test]
async fn proxy_and_management_require_their_keys() {
    let (app, client, mgmt, _dir) = app(false);

    for key in [None, Some("wrong"), Some("sgk_wrong")] {
        let r = call(
            &app,
            send_json("POST", "/v1/messages", key, messages_body()),
        )
        .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        assert_eq!(r.json()["error"], "unauthorized");
        let r = call(
            &app,
            send_json("POST", "/v1/messages/count_tokens", key, messages_body()),
        )
        .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        let r = call(&app, get("/api/v1/status", key)).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }
    // A client key is not a management key.
    let r = call(&app, get("/api/v1/status", Some(&client))).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = call(&app, get("/api/v1/keys", Some(&client))).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // x-api-key works for the proxy (Anthropic SDK style).
    let r = call(
        &app,
        Request::get("/v1/models")
            .header("x-api-key", &client)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.json()["data"].as_array().unwrap().len() > 1);
    let r = call(&app, get("/v1/models", None)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    let r = call(&app, get("/api/v1/status", Some(&mgmt))).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.header("cache-control"), Some("no-store"));

    // The old union-based client-key mirror endpoint is gone: client keys replicate only
    // inside the store's authenticated, versioned snapshots.
    let r = call(
        &app,
        send_json("POST", "/internal/switchgear/client-keys", None, json!({})),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn compat_mode_owns_v1_models_without_route_conflict() {
    let (app, client, mgmt, _dir) = app(true);
    let r = call(&app, get("/v1/models", Some(&client))).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["object"], "list");
    let r = call(&app, get("/v0/management/auth-files", None)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = call(&app, get("/v0/management/auth-files", Some(&mgmt))).await;
    assert_eq!(r.status, StatusCode::OK);
}

#[tokio::test]
async fn console_is_served_and_never_shadows_apis() {
    let (app, _client, mgmt, _dir) = app(false);

    let index = call(&app, get("/", None)).await;
    assert_eq!(index.status, StatusCode::OK);
    assert!(
        index
            .header("content-type")
            .unwrap()
            .starts_with("text/html")
    );
    assert!(index.text().contains("switchgear"));
    assert_eq!(index.header("x-frame-options"), Some("DENY"));

    let js = call(&app, get("/app.js", None)).await;
    assert_eq!(js.status, StatusCode::OK);
    assert!(js.header("content-type").unwrap().contains("javascript"));
    let css = call(&app, get("/styles.css", None)).await;
    assert_eq!(css.status, StatusCode::OK);

    // Self-hosted OFL fonts are embedded and served with font/woff2 + immutable caching.
    for font in [
        "/fonts/figtree-400.woff2",
        "/fonts/commit-mono-400.woff2",
        "/fonts/big-shoulders-800.woff2",
    ] {
        let f = call(&app, get(font, None)).await;
        assert_eq!(f.status, StatusCode::OK, "{font}");
        assert_eq!(f.header("content-type"), Some("font/woff2"), "{font}");
        assert!(
            f.header("cache-control")
                .unwrap_or_default()
                .contains("immutable"),
            "{font}"
        );
    }

    // Client-side route → shell; missing asset → 404.
    let spa = call(&app, get("/routing/explain", None)).await;
    assert_eq!(spa.status, StatusCode::OK);
    assert!(spa.text().contains("switchgear"));
    assert_eq!(
        call(&app, get("/missing.png", None)).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&app, get("/../Cargo.toml", None)).await.status,
        StatusCode::NOT_FOUND
    );

    // API prefixes get JSON 404s, not the console.
    for path in ["/api/v1/nope", "/v1/nope", "/v0/nope", "/internal/nope"] {
        let r = call(&app, get(path, Some(&mgmt))).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
        assert!(r.header("content-type").unwrap().contains("json"), "{path}");
    }

    let health = call(&app, get("/healthz", None)).await;
    assert_eq!(health.status, StatusCode::OK);
    let h = health.json();
    assert_eq!(h["status"], "ok");
    assert_eq!(h["role"], "standalone");
    assert_eq!(h["node_id"], "hub-auth");
    assert!(!health.text().contains(&mgmt));
}

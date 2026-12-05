//! Scoped client keys end to end: a work-only key balances and fails over across the
//! work-tagged accounts and gets `503` once they are all rate limited, without ever
//! reaching the personal account, while an unrestricted key keeps using it.

use super::*;
use crate::build_hub_router;
use std::collections::HashSet;

/// Upstream that answers `200` SSE for every known credential, except the ones listed in
/// `limited`, which get a `429`.
#[derive(Default)]
struct ScopeMock {
    seen: Mutex<Vec<String>>,
    limited: Mutex<HashSet<String>>,
}

const WORK_A: &str = "key-work-a";
const WORK_B: &str = "key-work-b";
const PERSONAL: &str = "key-personal";

async fn scope_messages(State(mock): State<Arc<ScopeMock>>, headers: HeaderMap) -> Response {
    let cred = credential_of(&headers);
    mock.seen.lock().unwrap().push(cred.clone());
    if mock.limited.lock().unwrap().contains(&cred) {
        return Response::builder()
            .status(StatusCode::TOO_MANY_REQUESTS)
            .header("content-type", "application/json")
            .header("retry-after", "1800")
            .header("anthropic-ratelimit-unified-status", "rejected")
            .body(Body::from(
                r#"{"type":"error","error":{"type":"rate_limit_error","message":"limit"}}"#,
            ))
            .unwrap();
    }
    if ![WORK_A, WORK_B, PERSONAL].contains(&cred.as_str()) {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({"type":"error","error":{"type":"authentication_error"}})),
        )
            .into_response();
    }
    let chunks: Vec<Result<Bytes, std::io::Error>> = SSE_BODY
        .split_inclusive("\n\n")
        .map(|c| Ok(Bytes::from(c.to_string())))
        .collect();
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .body(Body::from_stream(futures_util::stream::iter(chunks)))
        .unwrap()
}

impl ScopeMock {
    fn seen(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }

    fn limit(&self, cred: &str) {
        self.limited.lock().unwrap().insert(cred.to_string());
    }
}

fn with_api_key(req: Request<Body>, key: &str) -> Request<Body> {
    let (mut parts, body) = req.into_parts();
    parts
        .headers
        .insert("x-api-key", http::HeaderValue::from_str(key).unwrap());
    Request::from_parts(parts, body)
}

#[tokio::test]
async fn work_scoped_key_never_touches_the_personal_account() {
    let mock = Arc::new(ScopeMock::default());
    let upstream = Server::start(
        Router::new()
            .route("/v1/messages", post(scope_messages))
            .with_state(mock.clone()),
    )
    .await;

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FileStore::open_or_init(dir.path(), "hub-scope").unwrap());
    let mut work_a = account("work-a", 1.0);
    work_a.tags = vec!["work".into()];
    store.upsert_account(work_a).unwrap();
    store.upsert_account(account("work-b", 1.0)).unwrap();
    // The personal account is untagged, the biggest plan, and has the most urgent surplus.
    store.upsert_account(account("personal", 20.0)).unwrap();
    for (id, key) in [
        ("work-a", WORK_A),
        ("work-b", WORK_B),
        ("personal", PERSONAL),
    ] {
        store
            .update_credentials(
                &AccountId::new(id),
                AccountCredentials::ApiKey(SecretString::new(key)),
            )
            .unwrap();
    }
    let now = Utc::now();
    for (id, util, reset) in [
        ("work-a", 0.30, now + Duration::hours(6)),
        ("work-b", 0.50, now + Duration::days(5)),
        ("personal", 0.05, now + Duration::hours(12)),
    ] {
        store
            .update_quota(&AccountId::new(id), weekly(util, reset))
            .unwrap();
    }
    let open_key = store.mint_client_key("laptop").unwrap();
    let open_key = open_key.expose_secret().to_string();
    let mgmt = store.key_ring().management_key.expose_secret().to_string();

    let mut config = SwitchgearConfig::default();
    config.cluster.node_id = "hub-scope".into();
    let state = hub(config, store.clone(), &upstream.url, None);
    let app = build_hub_router(state.clone());

    // Tag work-b live through the API.
    let tagged = call(
        &app,
        send_json(
            "POST",
            "/api/v1/accounts/work-b/tags",
            Some(&mgmt),
            json!({ "tags": [" Work "] }),
        ),
    )
    .await;
    assert_eq!(tagged.status, StatusCode::OK, "{}", tagged.text());
    assert_eq!(tagged.json()["config"]["tags"], json!(["work"]));
    let missing = call(
        &app,
        send_json(
            "POST",
            "/api/v1/accounts/nope/tags",
            Some(&mgmt),
            json!({ "tags": ["work"] }),
        ),
    )
    .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    let bad = call(
        &app,
        send_json(
            "POST",
            "/api/v1/accounts/work-b/tags",
            Some(&open_key),
            json!({ "tags": ["work"] }),
        ),
    )
    .await;
    assert_eq!(
        bad.status,
        StatusCode::UNAUTHORIZED,
        "client keys cannot tag"
    );

    // Mint the work-only key through the API.
    let minted = call(
        &app,
        send_json(
            "POST",
            "/api/v1/keys",
            Some(&mgmt),
            json!({ "name": "work-laptop", "allowed_tags": ["work"] }),
        ),
    )
    .await;
    assert_eq!(minted.status, StatusCode::CREATED, "{}", minted.text());
    let minted = minted.json();
    assert_eq!(minted["name"], "work-laptop");
    assert_eq!(minted["scope"], json!({ "allowed_tags": ["work"] }));
    let work_key = minted["key"].as_str().unwrap().to_string();
    let blank = call(
        &app,
        send_json(
            "POST",
            "/api/v1/keys",
            Some(&mgmt),
            json!({ "name": "oops", "allowed_tags": ["  "] }),
        ),
    )
    .await;
    assert_eq!(
        blank.status,
        StatusCode::BAD_REQUEST,
        "a blank tag must not mint an unrestricted key"
    );

    // Listing shows scopes, never values.
    let listed = call(&app, get("/api/v1/keys", Some(&mgmt))).await;
    assert_eq!(listed.status, StatusCode::OK);
    let text = listed.text();
    assert!(!text.contains(&work_key) && !text.contains(&open_key));
    let listed = listed.json();
    assert_eq!(listed["keys"], json!(["laptop", "work-laptop"]));
    assert_eq!(
        listed["entries"],
        json!([
            {
                "name": "laptop",
                "scope": {},
                "paused": false,
                "background": false,
                "max_requests_per_hour": null,
                "max_tokens_per_hour": null,
                "requests_1h": 0,
                "tokens_1h": 0,
                "tripped": null,
                "versions": [],
            },
            {
                "name": "work-laptop",
                "scope": { "allowed_tags": ["work"] },
                "paused": false,
                "background": false,
                "max_requests_per_hour": null,
                "max_tokens_per_hour": null,
                "requests_1h": 0,
                "tokens_1h": 0,
                "tripped": null,
                "versions": [],
            },
        ])
    );

    // Explain: unscoped picks personal; as work-laptop, personal is out of scope.
    let explain = "/api/v1/route/explain?model=claude-opus-5-5";
    let open = call(&app, get(explain, Some(&mgmt))).await.json();
    assert_eq!(open["selected"], "personal", "{open}");
    let scoped = call(
        &app,
        get(&format!("{explain}&client=work-laptop"), Some(&mgmt)),
    )
    .await;
    assert_eq!(scoped.status, StatusCode::OK, "{}", scoped.text());
    let scoped = scoped.json();
    assert_eq!(scoped["selected"], "work-a", "{scoped}");
    let personal = scoped["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["account_id"] == "personal")
        .cloned()
        .unwrap();
    assert_eq!(personal["eligible"], false);
    assert_eq!(personal["excluded_reason"], "not_in_key_scope");
    let unknown = call(&app, get(&format!("{explain}&client=ghost"), Some(&mgmt))).await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    let as_laptop = call(&app, get(&format!("{explain}&client=laptop"), Some(&mgmt))).await;
    assert_eq!(as_laptop.json()["selected"], "personal");

    let send = |key: &str| send_json("POST", "/v1/messages", Some(key), messages_body());

    // The unrestricted key goes to personal (and binds its session there).
    let reply = call(&app, send(&open_key)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    assert_eq!(mock.seen(), vec![PERSONAL]);

    // The work key, same conversation, stays inside its scope.
    let reply = call(&app, send(&work_key)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    assert_eq!(reply.text(), SSE_BODY);
    assert_eq!(mock.seen(), vec![PERSONAL, WORK_A]);
    assert_eq!(
        state.scheduler().affinity_count(Utc::now()),
        2,
        "the scoped key's session binding is kept apart from the unrestricted one"
    );

    // Presenting the management key alongside the work key does not widen the scope.
    let both = with_api_key(send(&mgmt), &work_key);
    let reply = call(&app, both).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    assert_eq!(mock.seen(), vec![PERSONAL, WORK_A, WORK_A]);

    // work-a is rate limited: fail over to work-b, not to personal.
    mock.limit(WORK_A);
    let reply = call(&app, send(&work_key)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    assert_eq!(mock.seen()[3..], [WORK_A, WORK_B]);

    // Both work accounts rate limited: 503, and personal is still never touched.
    mock.limit(WORK_B);
    let reply = call(&app, send(&work_key)).await;
    assert_eq!(
        reply.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        reply.text()
    );
    assert_eq!(reply.json()["error"], "no_account_available");
    assert!(reply.text().contains("scope"), "{}", reply.text());
    let after = mock.seen();
    assert_eq!(after[5..], [WORK_B]);
    let reply = call(&app, send(&work_key)).await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        mock.seen().len(),
        after.len(),
        "nothing in scope is left to try"
    );

    // Every request the work key made reached only work accounts.
    let personal_calls = mock.seen().iter().filter(|c| *c == PERSONAL).count();
    assert_eq!(personal_calls, 1, "only the unrestricted key's request");
    let scoped = call(
        &app,
        get(&format!("{explain}&client=work-laptop"), Some(&mgmt)),
    )
    .await;
    assert_eq!(scoped.json()["selected"], Value::Null);

    // Unrestricted traffic (client key or management key) still reaches personal.
    for key in [&open_key, &mgmt] {
        let reply = call(&app, send(key)).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
        assert_eq!(mock.seen().last().map(String::as_str), Some(PERSONAL));
    }

    upstream.stop().await;
}

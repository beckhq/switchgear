//! Contract tests: the JSON shapes T3 Code's `kind: 'cliproxy'` usage source decodes.

use super::*;
use axum::body::{Body, to_bytes};
use chrono::{Duration, TimeZone};
use http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use switchgear_core::{
    AccountConfig, AccountHealth, AccountId, CredentialVersion, OverageState, ProviderKind,
    QuotaSnapshot, WindowState, WindowStatus,
};
use tower::ServiceExt;

const MGMT_KEY: &str = "test-management-key-0001";
const CLIENT_KEY: &str = "test-client-key-0001";

fn now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 1, 15, 12, 0, 0).unwrap()
}

struct MockSource {
    management: SecretString,
    client: SecretString,
    accounts: Vec<AccountRecord>,
    models: Vec<ModelInfo>,
}

impl CompatDataSource for MockSource {
    fn accounts(&self) -> Vec<AccountRecord> {
        self.accounts.clone()
    }
    fn models(&self) -> Vec<ModelInfo> {
        self.models.clone()
    }
    fn verify_management_key(&self, candidate: &str) -> bool {
        self.management.ct_eq(candidate)
    }
    fn verify_client_key(&self, candidate: &str) -> bool {
        self.client.ct_eq(candidate)
    }
}

fn window(utilization: f64, reset_in: Duration, window_secs: u64) -> WindowState {
    WindowState {
        utilization,
        reset_at: Some(now() + reset_in),
        status: WindowStatus::Allowed,
        window_secs,
    }
}

fn record(id: &str, provider: ProviderKind, capacity_weight: f64) -> AccountRecord {
    AccountRecord {
        config: AccountConfig {
            id: AccountId::new(id),
            provider,
            label: id.to_string(),
            email: None,
            capacity_weight,
            priority: 100,
            allow_overage: false,
            enabled: true,
            has_session_limit: None,
            tags: Vec::new(),
            base_url: None,
        },
        quota: QuotaSnapshot::default(),
        health: AccountHealth::default(),
        version: CredentialVersion::new(1, 1),
        created_at: now() - Duration::days(30),
        updated_at: now() - Duration::minutes(5),
        last_refresh: Some(now() - Duration::hours(1)),
        auth_type: "oauth".to_string(),
    }
}

fn raw_signals() -> BTreeMap<String, String> {
    [
        ("Anthropic-Ratelimit-Unified-5h-Utilization", "0.37"),
        ("Anthropic-Ratelimit-Unified-5h-Reset", "1768482960"),
        ("Anthropic-Ratelimit-Unified-7d-Utilization", "0.61"),
        ("Anthropic-Ratelimit-Unified-Status", "allowed"),
        (
            "Anthropic-Ratelimit-Unified-Representative-Claim",
            "five_hour",
        ),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

fn source() -> Arc<MockSource> {
    // acct-a: 6.5x Claude with 5h + 7d windows, a model bucket and overage state.
    let mut a = record("acct-a", ProviderKind::Anthropic, 6.5);
    a.config.email = Some("user-a@example.com".to_string());
    a.config.priority = 200;
    a.health.total_success = 42;
    a.health.total_failed = 3;
    a.quota = QuotaSnapshot {
        observed_at: Some(now() - Duration::minutes(1)),
        session_5h: Some(window(0.37, Duration::minutes(76), 18_000)),
        weekly_7d: Some(window(0.61, Duration::hours(27), 604_800)),
        model_buckets: [(
            "claude-opus".to_string(),
            window(0.25, Duration::hours(27), 604_800),
        )]
        .into_iter()
        .collect(),
        overage: Some(OverageState {
            status: WindowStatus::Allowed,
            utilization: Some(0.1),
            reset_at: None,
            disabled_reason: None,
        }),
        representative_claim: Some("five_hour".to_string()),
        raw_signals: raw_signals(),
    };

    // acct-b: 20x Claude, weekly only, cooling down.
    let mut b = record("acct-b", ProviderKind::Anthropic, 20.0);
    b.quota.weekly_7d = Some(window(0.9, Duration::hours(3), 604_800));
    b.health.cooldown_until = Some(now() + Duration::minutes(10));
    b.health.cooldown_reason = Some("upstream 429".to_string());

    // acct-c: disabled, tiny weight, cooldown already expired.
    let mut c = record("acct-c", ProviderKind::Anthropic, 0.2);
    c.config.enabled = false;
    c.health.cooldown_until = Some(now() - Duration::minutes(1));

    // acct-d: a Codex account, to check per-provider filtering.
    let d = record("acct-d", ProviderKind::OpenAi, 1.0);

    let model = |id: &str, provider, owned_by: &str| ModelInfo {
        id: id.to_string(),
        provider,
        owned_by: owned_by.to_string(),
        created: 1_700_000_000,
    };
    Arc::new(MockSource {
        management: SecretString::new(MGMT_KEY),
        client: SecretString::new(CLIENT_KEY),
        accounts: vec![a, b, c, d],
        models: vec![
            model("claude-opus-5-5", ProviderKind::Anthropic, "anthropic"),
            model("claude-sonnet-5-5", ProviderKind::Anthropic, "anthropic"),
            model("gpt-test", ProviderKind::OpenAi, "openai"),
        ],
    })
}

fn router() -> Router {
    compat_router_with_clock(source(), Arc::new(now))
}

async fn send(req: Request<Body>) -> (StatusCode, String) {
    let res = router().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), 1 << 20).await.unwrap();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

fn get_req(uri: &str, headers: &[(&str, &str)]) -> Request<Body> {
    let mut b = Request::builder().method(Method::GET).uri(uri);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    b.body(Body::empty()).unwrap()
}

fn bearer(key: &str) -> (&'static str, String) {
    ("authorization", format!("Bearer {key}"))
}

async fn get_json(uri: &str, key: &str) -> (StatusCode, Value) {
    let (name, value) = bearer(key);
    let (status, body) = send(get_req(uri, &[(name, &value)])).await;
    (status, serde_json::from_str(&body).unwrap())
}

async fn api_call(key: &str, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v0/management/api-call")
        .header("authorization", format!("Bearer {key}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let (status, body) = send(req).await;
    (status, serde_json::from_str(&body).unwrap())
}

fn file<'a>(body: &'a Value, id: &str) -> &'a Value {
    body["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == id)
        .unwrap()
}

// ---------- auth ----------

#[tokio::test]
async fn auth_files_rejects_missing_and_wrong_keys() {
    let cases: Vec<Vec<(&str, String)>> = vec![
        vec![],
        vec![bearer("wrong-key")],
        vec![("authorization", MGMT_KEY.to_string())], // no scheme
        vec![("authorization", "Basic dXNlcjpwYXNz".to_string())],
        vec![bearer(CLIENT_KEY)], // client key is not a management key
        vec![("x-api-key", MGMT_KEY.to_string())], // management is bearer-only
    ];
    for headers in cases {
        let headers: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let (status, body) = send(get_req("/v0/management/auth-files", &headers)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "headers {headers:?}");
        let body: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["error"], "unauthorized");
    }
}

#[tokio::test]
async fn bearer_scheme_is_case_insensitive() {
    let value = format!("bearer {MGMT_KEY}");
    let (status, _) = send(get_req(
        "/v0/management/auth-files",
        &[("authorization", &value)],
    ))
    .await;
    assert_eq!(status, StatusCode::OK);
}

// ---------- auth-files ----------

#[tokio::test]
async fn auth_files_has_exact_shape() {
    let (status, body) = get_json("/v0/management/auth-files", MGMT_KEY).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body.as_object().unwrap().keys().collect::<Vec<_>>(),
        vec!["files"]
    );
    assert_eq!(body["files"].as_array().unwrap().len(), 4);

    let a = file(&body, "acct-a");
    let mut keys: Vec<&str> = a.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    let mut expected = vec![
        "id",
        "name",
        "account",
        "account_type",
        "auth_index",
        "provider",
        "type",
        "email",
        "label",
        "status",
        "status_message",
        "disabled",
        "unavailable",
        "priority",
        "weight",
        "success",
        "failed",
        "created_at",
        "updated_at",
        "modtime",
        "last_refresh",
        "cooldowns",
        "quota",
        "model_quotas",
        "runtime_only",
        "source",
    ];
    expected.sort_unstable();
    assert_eq!(keys, expected);

    assert_eq!(
        *a,
        json!({
            "id": "acct-a",
            "name": "acct-a",
            "account": "user-a@example.com",
            "account_type": "oauth",
            "auth_index": auth_index("acct-a"),
            "provider": "claude",
            "type": "claude",
            "email": "user-a@example.com",
            "label": "acct-a",
            "status": "active",
            "status_message": "",
            "disabled": false,
            "unavailable": false,
            "priority": 200,
            "weight": 13,
            "success": 42,
            "failed": 3,
            "created_at": "2025-12-16T12:00:00Z",
            "updated_at": "2026-01-15T11:55:00Z",
            "modtime": "2026-01-15T11:55:00Z",
            "last_refresh": "2026-01-15T11:00:00Z",
            "cooldowns": [],
            "quota": {
                "observed_at": "2026-01-15T11:59:00Z",
                "signals": {
                    "Anthropic-Ratelimit-Unified-5h-Reset": "1768482960",
                    "Anthropic-Ratelimit-Unified-5h-Utilization": "0.37",
                    "Anthropic-Ratelimit-Unified-7d-Utilization": "0.61",
                    "Anthropic-Ratelimit-Unified-Representative-Claim": "five_hour",
                    "Anthropic-Ratelimit-Unified-Status": "allowed",
                },
            },
            "model_quotas": {
                "claude-opus": {
                    "observed_at": "2026-01-15T11:59:00Z",
                    "signals": {
                        "anthropic-ratelimit-unified-claude-opus-reset": (now() + Duration::hours(27)).timestamp().to_string(),
                        "anthropic-ratelimit-unified-claude-opus-status": "allowed",
                        "anthropic-ratelimit-unified-claude-opus-utilization": "0.25",
                        "anthropic-ratelimit-unified-claude-opus-window-secs": "604800",
                    },
                },
            },
            "runtime_only": false,
            "source": "file",
        })
    );
}

#[tokio::test]
async fn auth_files_preserves_raw_signals_verbatim() {
    let (_, body) = get_json("/v0/management/auth-files", MGMT_KEY).await;
    let signals: BTreeMap<String, String> =
        serde_json::from_value(file(&body, "acct-a")["quota"]["signals"].clone()).unwrap();
    assert_eq!(signals, raw_signals());
}

#[tokio::test]
async fn auth_files_reflects_cooldown_disabled_and_weight() {
    let (_, body) = get_json("/v0/management/auth-files", MGMT_KEY).await;

    let b = file(&body, "acct-b");
    assert_eq!(b["unavailable"], true);
    assert_eq!(b["status"], "cooldown");
    assert_eq!(b["status_message"], "upstream 429");
    assert_eq!(b["weight"], 40);
    assert_eq!(b["account"], "acct-b"); // falls back to the label
    assert!(
        b.get("email").is_none(),
        "absent email must be omitted, not null"
    );
    assert_eq!(
        b["cooldowns"],
        json!([{ "model": null, "until": "2026-01-15T12:10:00Z", "reason": "upstream 429" }])
    );
    assert_eq!(b["model_quotas"], json!({}));
    assert_eq!(b["quota"], json!({ "observed_at": null, "signals": {} }));

    let c = file(&body, "acct-c");
    assert_eq!(c["status"], "disabled");
    assert_eq!(c["disabled"], true);
    assert_eq!(
        c["unavailable"], false,
        "expired cooldown is not unavailable"
    );
    assert_eq!(c["cooldowns"], json!([]));
    assert_eq!(c["weight"], 1, "weight is at least 1");

    assert_eq!(file(&body, "acct-d")["provider"], "codex");
}

/// Mirrors T3 Code's `AuthFile` schema: required strings, optional string `email`,
/// optional boolean `disabled`.
#[tokio::test]
async fn auth_files_decodes_with_t3_code_schema() {
    let (_, body) = get_json("/v0/management/auth-files", MGMT_KEY).await;
    for f in body["files"].as_array().unwrap() {
        for key in ["id", "auth_index", "provider"] {
            assert!(f[key].is_string(), "{key} must be a string");
        }
        assert!(f.get("email").is_none_or(Value::is_string));
        assert!(f["disabled"].is_boolean());
    }
}

#[tokio::test]
async fn auth_files_never_leaks_secrets_or_paths() {
    let (name, value) = bearer(MGMT_KEY);
    let (status, raw) = send(get_req("/v0/management/auth-files", &[(name, &value)])).await;
    assert_eq!(status, StatusCode::OK);
    for needle in [
        MGMT_KEY, CLIENT_KEY, "/Users/", "/home/", "C:\\", ".json", "sk-ant",
    ] {
        assert!(!raw.contains(needle), "response contains {needle:?}");
    }
    let body: Value = serde_json::from_str(&raw).unwrap();
    for f in body["files"].as_array().unwrap() {
        for key in f.as_object().unwrap().keys() {
            let key = key.to_ascii_lowercase();
            for banned in ["token", "secret", "key", "path", "password", "credential"] {
                assert!(!key.contains(banned), "field {key:?} looks secret-bearing");
            }
        }
    }
}

#[test]
fn auth_index_is_stable_fnv1a() {
    // FNV-1a 64-bit reference vectors.
    assert_eq!(auth_index(""), "cbf29ce484222325");
    assert_eq!(auth_index("a"), "af63dc4c8601ec8c");
    assert_eq!(auth_index("acct-a"), auth_index("acct-a"));
    assert_ne!(auth_index("acct-a"), auth_index("acct-b"));
    assert_eq!(auth_index("acct-a").len(), 16);
}

// ---------- /v1/models ----------

#[tokio::test]
async fn models_accepts_client_and_management_keys() {
    let client_bearer = format!("Bearer {CLIENT_KEY}");
    let mgmt_bearer = format!("Bearer {MGMT_KEY}");
    let accepted: [&[(&str, &str)]; 4] = [
        &[("authorization", &client_bearer)],
        &[("authorization", &mgmt_bearer)],
        &[("x-api-key", CLIENT_KEY)],
        &[("x-api-key", MGMT_KEY)],
    ];
    for headers in accepted {
        let (status, body) = send(get_req("/v1/models", headers)).await;
        assert_eq!(status, StatusCode::OK, "headers {headers:?}");
        let body: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["object"], "list");
        assert_eq!(
            body["data"][0],
            json!({ "id": "claude-opus-5-5", "object": "model", "created": 1_700_000_000, "owned_by": "anthropic" })
        );
        assert_eq!(body["data"].as_array().unwrap().len(), 3);
    }
}

#[tokio::test]
async fn models_rejects_missing_and_wrong_keys() {
    let wrong = "Bearer nope".to_string();
    let rejected: [&[(&str, &str)]; 3] =
        [&[], &[("authorization", &wrong)], &[("x-api-key", "nope")]];
    for headers in rejected {
        let (status, _) = send(get_req("/v1/models", headers)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "headers {headers:?}");
    }
}

#[tokio::test]
async fn account_models_filters_by_provider() {
    let (status, body) = get_json("/v0/management/auth-files/models?name=acct-a", MGMT_KEY).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({ "models": [{ "id": "claude-opus-5-5" }, { "id": "claude-sonnet-5-5" }] })
    );
    let (_, body) = get_json("/v0/management/auth-files/models?name=acct-d", MGMT_KEY).await;
    assert_eq!(body, json!({ "models": [{ "id": "gpt-test" }] }));

    let (status, _) = get_json("/v0/management/auth-files/models?name=nobody", MGMT_KEY).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = get_json("/v0/management/auth-files/models?name=acct-a", CLIENT_KEY).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

// ---------- api-call (Claude usage only) ----------

fn usage_call(index: &str) -> Value {
    json!({
        "auth_index": index,
        "method": "GET",
        "url": api_call::CLAUDE_USAGE_URL,
        "header": { "Authorization": "Bearer $TOKEN$", "anthropic-beta": "oauth-2025-04-20" },
    })
}

#[tokio::test]
async fn api_call_synthesizes_claude_usage() {
    let (status, body) = api_call(MGMT_KEY, usage_call(&auth_index("acct-a"))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status_code"], 200);
    let usage: Value = serde_json::from_str(body["body"].as_str().unwrap()).unwrap();
    assert_eq!(
        usage,
        json!({
            "five_hour": { "utilization": 37.0, "resets_at": "2026-01-15T13:16:00Z" },
            "seven_day": { "utilization": 61.0, "resets_at": "2026-01-16T15:00:00Z" },
            "extra_usage": { "is_enabled": true, "monthly_limit": null, "used_credits": null, "utilization": 10.0 },
            "limits": [{
                "kind": "weekly_scoped",
                "percent": 25.0,
                "resets_at": "2026-01-16T15:00:00Z",
                "scope": { "model": { "display_name": "claude-opus" } },
            }],
        })
    );
    assert!(!body.to_string().contains("$TOKEN$"));
}

#[tokio::test]
async fn api_call_reports_missing_session_cap_and_elapsed_reset() {
    let mut src = Arc::try_unwrap(source()).ok().unwrap();
    src.accounts[1].quota.weekly_7d.as_mut().unwrap().reset_at = Some(now() - Duration::minutes(1));
    let app = compat_router_with_clock(Arc::new(src), Arc::new(now));
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v0/management/api-call")
        .header("authorization", format!("Bearer {MGMT_KEY}"))
        .body(Body::from(usage_call(&auth_index("acct-b")).to_string()))
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    let body: Value =
        serde_json::from_slice(&to_bytes(res.into_body(), 1 << 20).await.unwrap()).unwrap();
    let usage: Value = serde_json::from_str(body["body"].as_str().unwrap()).unwrap();
    assert_eq!(usage["five_hour"], Value::Null);
    assert_eq!(
        usage["seven_day"],
        json!({ "utilization": 0.0, "resets_at": null })
    );
    assert_eq!(usage["extra_usage"], Value::Null);
    assert_eq!(usage["limits"], json!([]));
}

#[tokio::test]
async fn api_call_refuses_everything_else() {
    let index = auth_index("acct-a");
    let (status, _) = api_call(CLIENT_KEY, usage_call(&index)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let mut other_url = usage_call(&index);
    other_url["url"] = json!("https://api.anthropic.com/v1/messages");
    assert_eq!(api_call(MGMT_KEY, other_url).await.0, StatusCode::FORBIDDEN);

    let mut post = usage_call(&index);
    post["method"] = json!("POST");
    assert_eq!(api_call(MGMT_KEY, post).await.0, StatusCode::FORBIDDEN);

    let codex = usage_call(&auth_index("acct-d"));
    assert_eq!(api_call(MGMT_KEY, codex).await.0, StatusCode::FORBIDDEN);

    let unknown = usage_call("0000000000000000");
    assert_eq!(api_call(MGMT_KEY, unknown).await.0, StatusCode::NOT_FOUND);

    assert_eq!(
        api_call(MGMT_KEY, json!({ "nope": 1 })).await.0,
        StatusCode::BAD_REQUEST
    );
}

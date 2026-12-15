//! Read-only MCP (Model Context Protocol) JSON-RPC 2.0 server over stdio.
//!
//! Reads newline-delimited JSON-RPC messages from stdin and writes single-line JSON-RPC
//! responses to stdout. Never prints logs or banners to stdout; diagnostics go to stderr.

use crate::client::Api;
use crate::util::{Result, load_config_or_default};
use serde_json::{Value, json};
use std::path::Path;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};

const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";
const SUPPORTED_PROTOCOL_VERSIONS: [&str; 2] = ["2024-11-05", "2025-03-26"];

const ERR_PARSE: i64 = -32700;
const ERR_INVALID_REQUEST: i64 = -32600;
const ERR_METHOD_NOT_FOUND: i64 = -32601;

/// Runs the read-only MCP server on process stdin/stdout, talking to the configured hub.
pub async fn run_stdio(config_path: &Path, url: Option<&str>) -> Result<()> {
    let config = load_config_or_default(config_path)?;
    let api = Api::new(&config, url)?;
    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    serve_stdio(stdin, stdout, &api).await
}

/// Processes newline-delimited JSON-RPC 2.0 requests from `reader` and writes single-line
/// JSON-RPC responses to `writer` until EOF.
pub async fn serve_stdio<R, W>(mut reader: R, mut writer: W, api: &Api) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(reply) = handle_line(trimmed, api).await {
            let mut out = serde_json::to_string(&reply)?;
            out.push('\n');
            writer.write_all(out.as_bytes()).await?;
            writer.flush().await?;
        }
    }
    Ok(())
}

/// Handles a single JSON-RPC 2.0 line. Returns `None` for notifications (messages without `id`).
pub async fn handle_line(line: &str, api: &Api) -> Option<Value> {
    let parsed: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
            return Some(jsonrpc_error(
                Value::Null,
                ERR_PARSE,
                format!("parse error: {e}"),
            ));
        }
    };

    let Some(obj) = parsed.as_object() else {
        return Some(jsonrpc_error(
            Value::Null,
            ERR_INVALID_REQUEST,
            "invalid request: expected JSON object",
        ));
    };

    // JSON-RPC notifications omit `id` (or have no `id` field) and must receive no response.
    let id = match obj.get("id") {
        Some(id) if !id.is_null() => Some(id.clone()),
        Some(_) => Some(Value::Null),
        None => None,
    };

    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return id.map(|id| {
            jsonrpc_error(
                id,
                ERR_INVALID_REQUEST,
                "invalid request: missing string `method`",
            )
        });
    };

    let params = obj.get("params");

    // Notifications never produce a response.
    let id = id?;

    let response = match method {
        "initialize" => jsonrpc_result(id, handle_initialize(params)),
        "ping" => jsonrpc_result(id, json!({})),
        "tools/list" => jsonrpc_result(id, handle_tools_list()),
        "tools/call" => jsonrpc_result(id, handle_tools_call(params, api).await),
        _ => jsonrpc_error(
            id,
            ERR_METHOD_NOT_FOUND,
            format!("method not found: {method}"),
        ),
    };
    Some(response)
}

fn jsonrpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        },
    })
}

fn handle_initialize(params: Option<&Value>) -> Value {
    let requested = params
        .and_then(|p| p.get("protocolVersion"))
        .and_then(Value::as_str);
    let negotiated = requested
        .filter(|v| SUPPORTED_PROTOCOL_VERSIONS.contains(v))
        .unwrap_or(DEFAULT_PROTOCOL_VERSION);
    json!({
        "protocolVersion": negotiated,
        "capabilities": {
            "tools": {}
        },
        "serverInfo": {
            "name": "switchgear",
            "version": env!("CARGO_PKG_VERSION"),
        }
    })
}

fn handle_tools_list() -> Value {
    json!({
        "tools": [
            {
                "name": "pool_status",
                "description": "Read-only summary of Switchgear hub status, pooled accounts, pool fuel-gauge forecast, and external CLI quota sensors.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }
            },
            {
                "name": "route_explain",
                "description": "Explain how Switchgear would route a request for a model right now without consuming quota.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "model": {
                            "type": "string",
                            "description": "Target model identifier (e.g. claude-opus-5-5)"
                        },
                        "provider": {
                            "type": "string",
                            "description": "Optional provider name (default: anthropic)"
                        },
                        "client_key": {
                            "type": "string",
                            "description": "Optional client key name to evaluate under its scope and background flag"
                        }
                    },
                    "required": ["model"],
                    "additionalProperties": false
                }
            },
            {
                "name": "recommend_model",
                "description": "Query the strict role-matrix capacity oracle for the best (provider, model) candidate for a role right now.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "role": {
                            "type": "string",
                            "description": "Role name declared in the oracle matrix (e.g. author, reviewer, fast)"
                        },
                        "exclude_providers": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Providers to exclude (e.g. for cross-provider review diversity)"
                        },
                        "exclude_models": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Model names to exclude"
                        },
                        "client_key": {
                            "type": "string",
                            "description": "Optional client key name to evaluate under its scope and background flag"
                        },
                        "background": {
                            "type": "boolean",
                            "description": "Optional override to enforce wake-time reserve floors as background traffic"
                        }
                    },
                    "required": ["role"],
                    "additionalProperties": false
                }
            }
        ]
    })
}

fn tool_ok(payload: Value) -> Value {
    let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": payload,
        "isError": false,
    })
}

fn tool_err(message: impl Into<String>) -> Value {
    json!({
        "content": [{ "type": "text", "text": message.into() }],
        "isError": true,
    })
}

async fn handle_tools_call(params: Option<&Value>, api: &Api) -> Value {
    let Some(params_obj) = params.and_then(Value::as_object) else {
        return tool_err("invalid tools/call params: expected object");
    };
    let Some(name) = params_obj.get("name").and_then(Value::as_str) else {
        return tool_err("invalid tools/call params: missing tool `name`");
    };
    let args = match params_obj.get("arguments") {
        None | Some(Value::Null) => json!({}),
        Some(v) if v.is_object() => v.clone(),
        Some(_) => return tool_err("invalid tools/call params: `arguments` must be an object"),
    };

    match name {
        "pool_status" => call_pool_status(api).await,
        "route_explain" => call_route_explain(&args, api).await,
        "recommend_model" => call_recommend_model(&args, api).await,
        other => tool_err(format!("unknown read-only tool: {other}")),
    }
}

async fn call_pool_status(api: &Api) -> Value {
    let (status_res, accounts_res, forecast_res, sensors_res) = tokio::join!(
        api.get("/status"),
        api.get("/accounts"),
        api.get("/forecast"),
        api.get("/sensors"),
    );

    let status = match status_res {
        Ok(v) => v,
        Err(e) => return tool_err(format!("failed to fetch /api/v1/status: {e}")),
    };
    let accounts = match accounts_res {
        Ok(v) => v,
        Err(e) => return tool_err(format!("failed to fetch /api/v1/accounts: {e}")),
    };
    let forecast = match forecast_res {
        Ok(v) => v,
        Err(e) => return tool_err(format!("failed to fetch /api/v1/forecast: {e}")),
    };
    let sensors = match sensors_res {
        Ok(v) => v,
        Err(e) => return tool_err(format!("failed to fetch /api/v1/sensors: {e}")),
    };

    tool_ok(json!({
        "status": status,
        "accounts": accounts.get("accounts").cloned().unwrap_or(accounts),
        "forecast": forecast,
        "sensors": sensors.get("sensors").cloned().unwrap_or(sensors),
    }))
}

async fn call_route_explain(args: &Value, api: &Api) -> Value {
    let Some(model) = args
        .get("model")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return tool_err("route_explain requires a non-empty string `model`");
    };

    let mut body = serde_json::Map::new();
    body.insert("model".into(), json!(model));
    if let Some(provider) = args.get("provider") {
        match provider.as_str() {
            Some(p) if !p.trim().is_empty() => {
                body.insert("provider".into(), json!(p.trim()));
            }
            _ if provider.is_null() => {}
            _ => return tool_err("route_explain `provider` must be a non-empty string"),
        }
    }
    if let Some(client_key) = args.get("client_key") {
        match client_key.as_str() {
            Some(c) if !c.trim().is_empty() => {
                body.insert("client_key".into(), json!(c.trim()));
            }
            _ if client_key.is_null() => {}
            _ => return tool_err("route_explain `client_key` must be a non-empty string"),
        }
    }

    match api.post("/route/explain", &Value::Object(body)).await {
        Ok(resp) => tool_ok(resp),
        Err(e) => tool_err(format!("route_explain failed: {e}")),
    }
}

async fn call_recommend_model(args: &Value, api: &Api) -> Value {
    let Some(role) = args
        .get("role")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return tool_err("recommend_model requires a non-empty string `role`");
    };

    let mut body = serde_json::Map::new();
    body.insert("role".into(), json!(role));

    if let Some(val) = args.get("exclude_providers")
        && !val.is_null()
    {
        match string_array(val) {
            Some(list) => {
                body.insert("exclude_providers".into(), json!(list));
            }
            None => {
                return tool_err("recommend_model `exclude_providers` must be an array of strings");
            }
        }
    }
    if let Some(val) = args.get("exclude_models")
        && !val.is_null()
    {
        match string_array(val) {
            Some(list) => {
                body.insert("exclude_models".into(), json!(list));
            }
            None => {
                return tool_err("recommend_model `exclude_models` must be an array of strings");
            }
        }
    }
    if let Some(val) = args.get("client_key")
        && !val.is_null()
    {
        match val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            Some(c) => {
                body.insert("client_key".into(), json!(c));
            }
            None => return tool_err("recommend_model `client_key` must be a non-empty string"),
        }
    }
    if let Some(val) = args.get("background")
        && !val.is_null()
    {
        match val.as_bool() {
            Some(bg) => {
                body.insert("background".into(), json!(bg));
            }
            None => return tool_err("recommend_model `background` must be a boolean"),
        }
    }

    match api.post("/recommend", &Value::Object(body)).await {
        Ok(resp) => tool_ok(resp),
        Err(e) => tool_err(format!("recommend_model failed: {e}")),
    }
}

fn string_array(val: &Value) -> Option<Vec<String>> {
    let arr = val.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(item.as_str()?.to_string());
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, Utc};
    use std::sync::Arc;
    use switchgear_core::{
        AccountConfig, AccountId, ExternalSensorReading, ProviderKind, QuotaSnapshot, SensorBucket,
        SensorStatus, SwitchgearConfig, WindowState, WindowStatus,
    };
    use switchgear_providers::ProviderRegistry;
    use switchgear_server::{HubState, build_hub_router, serve};
    use switchgear_store::FileStore;
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    async fn start_test_hub() -> (
        String,
        switchgear_core::SecretString,
        oneshot::Sender<()>,
        std::path::PathBuf,
    ) {
        let dir = std::env::temp_dir().join(format!(
            "sg-mcp-test-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let store = Arc::new(FileStore::open_or_init(&dir, "hub-mcp-test").unwrap());

        let anth = AccountConfig {
            id: AccountId::new("anth-main"),
            provider: ProviderKind::Anthropic,
            label: "Anthropic Main".into(),
            email: None,
            capacity_weight: 6.5,
            priority: 100,
            allow_overage: false,
            enabled: true,
            has_session_limit: None,
            tags: vec!["work".into()],
            base_url: None,
        };
        let openai = AccountConfig {
            id: AccountId::new("openai-main"),
            provider: ProviderKind::OpenAi,
            label: "OpenAI Main".into(),
            email: None,
            capacity_weight: 6.5,
            priority: 100,
            allow_overage: false,
            enabled: true,
            has_session_limit: None,
            tags: vec!["work".into()],
            base_url: None,
        };
        store.upsert_account(anth).unwrap();
        store.upsert_account(openai).unwrap();

        let now = Utc::now();
        store
            .update_quota(
                &AccountId::new("anth-main"),
                QuotaSnapshot {
                    observed_at: Some(now),
                    weekly_7d: Some(WindowState {
                        utilization: 0.20,
                        reset_at: Some(now + Duration::days(3)),
                        status: WindowStatus::Allowed,
                        window_secs: 7 * 24 * 3600,
                    }),
                    ..QuotaSnapshot::default()
                },
            )
            .unwrap();
        store
            .update_quota(
                &AccountId::new("openai-main"),
                QuotaSnapshot {
                    observed_at: Some(now),
                    weekly_7d: Some(WindowState {
                        utilization: 0.30,
                        reset_at: Some(now + Duration::days(3)),
                        status: WindowStatus::Allowed,
                        window_secs: 7 * 24 * 3600,
                    }),
                    ..QuotaSnapshot::default()
                },
            )
            .unwrap();

        let mgmt = store.key_ring().management_key;
        let mut config = SwitchgearConfig::default();
        config.cluster.node_id = "hub-mcp-test".into();
        let state = Arc::new(
            HubState::new(config, store, Arc::new(ProviderRegistry::new()), None).unwrap(),
        );
        {
            let mut sensors = state.sensors.lock().unwrap();
            sensors.push(ExternalSensorReading {
                id: "antigravity".into(),
                label: "Antigravity (agy)".into(),
                status: SensorStatus::Ok,
                observed_at: Some(now),
                overall_remaining_pct: Some(88.0),
                buckets: vec![SensorBucket {
                    name: "gemini-4-neon weekly".into(),
                    remaining_pct: 88.0,
                    reset_at: Some(now + Duration::days(2)),
                    reset_hint: None,
                }],
                source: "agy".into(),
                raw_summary: None,
                error: None,
            });
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let router = build_hub_router(state);
        let (tx, rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = serve(listener, router, async {
                let _ = rx.await;
            })
            .await;
        });
        (url, mgmt, tx, dir)
    }

    #[tokio::test]
    async fn mcp_stdio_end_to_end_protocol_and_read_only_tools() {
        let (url, mgmt, shutdown, dir) = start_test_hub().await;
        let api = Api::with_key(&url, mgmt).unwrap();

        let input = [
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "test", "version": "1.0" } }
            })
            .to_string(),
            // Notification: must produce NO output line.
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            })
            .to_string(),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }).to_string(),
            json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }).to_string(),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "pool_status", "arguments": {} }
            })
            .to_string(),
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": { "name": "route_explain", "arguments": { "model": "claude-opus-5-5", "provider": "anthropic" } }
            })
            .to_string(),
            json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": { "name": "recommend_model", "arguments": { "role": "reviewer", "exclude_providers": ["anthropic", "antigravity"] } }
            })
            .to_string(),
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": { "name": "route_explain", "arguments": {} }
            })
            .to_string(),
            json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/mutate_something"
            })
            .to_string(),
            "{not valid json".to_string(),
        ]
        .join("\n")
            + "\n";

        let mut output: Vec<u8> = Vec::new();
        serve_stdio(std::io::Cursor::new(input.into_bytes()), &mut output, &api)
            .await
            .unwrap();

        let text = String::from_utf8(output).unwrap();
        let responses: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("bad JSON line {l:?}: {e}")))
            .collect();

        // 10 input lines minus 1 notification = 9 responses.
        assert_eq!(responses.len(), 9, "responses: {responses:#?}");

        // 1. initialize
        assert_eq!(responses[0]["id"], 1);
        assert_eq!(responses[0]["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(responses[0]["result"]["serverInfo"]["name"], "switchgear");

        // 2. ping
        assert_eq!(responses[1]["id"], 2);
        assert_eq!(responses[1]["result"], json!({}));

        // 3. tools/list: strictly 3 read-only tools.
        assert_eq!(responses[2]["id"], 3);
        let tools = responses[2]["result"]["tools"].as_array().unwrap();
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(
            names,
            vec!["pool_status", "route_explain", "recommend_model"]
        );

        // 4. pool_status
        assert_eq!(responses[3]["id"], 4);
        assert_eq!(responses[3]["result"]["isError"], false);
        assert_eq!(
            responses[3]["result"]["structuredContent"]["status"]["node_id"],
            "hub-mcp-test"
        );
        assert_eq!(
            responses[3]["result"]["structuredContent"]["accounts"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            responses[3]["result"]["structuredContent"]["sensors"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        // 5. route_explain
        assert_eq!(responses[4]["id"], 5);
        assert_eq!(responses[4]["result"]["isError"], false);
        assert_eq!(
            responses[4]["result"]["structuredContent"]["selected"],
            "anth-main"
        );

        // 6. recommend_model
        assert_eq!(responses[5]["id"], 6);
        assert_eq!(responses[5]["result"]["isError"], false);
        assert_eq!(
            responses[5]["result"]["structuredContent"]["recommended"]["provider"],
            "openai"
        );
        assert_eq!(
            responses[5]["result"]["structuredContent"]["recommended"]["model"],
            "gpt-6.3-astra"
        );

        // 7. Invalid arguments -> MCP isError: true
        assert_eq!(responses[6]["id"], 7);
        assert_eq!(responses[6]["result"]["isError"], true);

        // 8. Unknown method -> JSON-RPC -32601
        assert_eq!(responses[7]["id"], 8);
        assert_eq!(responses[7]["error"]["code"], ERR_METHOD_NOT_FOUND);

        // 9. Malformed JSON -> JSON-RPC -32700
        assert_eq!(responses[8]["id"], Value::Null);
        assert_eq!(responses[8]["error"]["code"], ERR_PARSE);

        let _ = shutdown.send(());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

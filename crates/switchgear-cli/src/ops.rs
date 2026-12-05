//! Day-2 commands: `status`, `forecast`, `telemetry`, `sensors`, `route`, `keys`, `accounts`, `login`,
//! `peer status|failback|promote|drill`.

use crate::client::{Api, healthz, local_hub, open_existing_store, open_store, segment};
use crate::util::{
    Result, err, expand, home, load_config, local_url, parse_duration, prompt_secret_line,
    read_stdin_secret, sanitize_id, stdin_is_terminal, stdout_is_terminal, take_secret_field,
    wipe_json,
};
use serde_json::{Value, json};
use std::io::Read;
use std::path::{Path, PathBuf};
use switchgear_core::{
    AccountConfig, AccountCredentials, AccountId, ClientKeyScope, ClusterRole,
    ComponentVersionStatus, ProviderKind, SecretString, SwitchgearConfig, compare_versions,
    normalize_tags,
};
use switchgear_providers::anthropic_oauth::PkceChallenge;
use switchgear_providers::{AnthropicProvider, parse_codex_auth_json};
use switchgear_store::FileStore;

fn print_json(value: &Value) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

/// Flattens repeatable, comma-separated values (`--allow-tags work,ci --allow-tags ops`).
///
/// A blank entry is an error rather than being dropped: a scope list that silently came
/// out empty would mint an unrestricted key.
pub fn split_list(values: &[String], flag: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for value in values {
        for part in value.split(',') {
            let part = part.trim();
            if part.is_empty() {
                return err(format!("{flag} has an empty entry"));
            }
            if !part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
            {
                return err(format!(
                    "{flag} entries may use only letters, digits, '-', '_' and '.' (got {part:?})"
                ));
            }
            out.push(part.to_string());
        }
    }
    Ok(out)
}

/// Normalized tags from repeatable/comma-separated flag values.
pub fn parse_tags(values: &[String], flag: &str) -> Result<Vec<String>> {
    Ok(normalize_tags(split_list(values, flag)?))
}

/// Builds a key scope from `--allow-accounts` / `--allow-tags` values.
pub fn parse_scope(accounts: &[String], tags: &[String]) -> Result<ClientKeyScope> {
    Ok(ClientKeyScope {
        allowed_accounts: split_list(accounts, "--allow-accounts")?
            .into_iter()
            .map(AccountId::new)
            .collect(),
        allowed_tags: split_list(tags, "--allow-tags")?,
        ..ClientKeyScope::default()
    }
    .normalized())
}

fn tags_of(value: &Value) -> Vec<String> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|t| t.as_str().map(str::to_string))
        .collect()
}

fn pct(v: &Value) -> String {
    v.as_f64()
        .map_or_else(|| "—".to_string(), |u| format!("{:.0}%", u * 100.0))
}

fn fmt_hours(hours: f64) -> String {
    let h = hours.max(0.0);
    if h >= 24.0 {
        format!("{:.1}d", h / 24.0)
    } else {
        format!("{h:.1}h")
    }
}

fn fmt_secs(secs: i64) -> String {
    let secs = secs.max(0);
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    if days > 0 {
        if hours > 0 {
            format!("{days}d {hours}h")
        } else {
            format!("{days}d")
        }
    } else if hours > 0 {
        if mins > 0 {
            format!("{hours}h {mins}m")
        } else {
            format!("{hours}h")
        }
    } else {
        format!("{}m", mins.max(1))
    }
}

fn fmt_ratio_pct(v: &Value) -> String {
    v.as_f64()
        .map_or_else(|| "—".to_string(), |r| format!("{:.1}%", r * 100.0))
}

fn fmt_usd(v: &Value) -> String {
    format!("${:.2}", v.as_f64().unwrap_or(0.0))
}

fn fmt_tokens(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.2}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}k", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

// ----- status -------------------------------------------------------------------------

pub async fn status(config_path: &Path, json_out: bool, url: Option<&str>) -> Result<()> {
    let config = load_config(config_path)?;
    if config.cluster.role == ClusterRole::Edge && url.is_none() {
        let base = local_url(&config);
        let Some(health) = healthz(&base).await else {
            return err(format!("edge at {base} is not running"));
        };
        if json_out {
            return print_json(&health);
        }
        println!(
            "edge {}  hubs healthy: {}/{}",
            health["node_id"].as_str().unwrap_or("?"),
            health["healthy_hubs"],
            health["hubs"].as_array().map_or(0, Vec::len)
        );
        for hub in health["hubs"].as_array().into_iter().flatten() {
            println!(
                "  {:<5} {}{}",
                if hub["healthy"] == true { "ok" } else { "DOWN" },
                hub["url"].as_str().unwrap_or("?"),
                hub["last_error"]
                    .as_str()
                    .map(|e| format!("  ({e})"))
                    .unwrap_or_default()
            );
        }
        return Ok(());
    }
    let api = Api::new(&config, url)?;
    let status = api.get("/status").await?;
    let accounts = api.get("/accounts").await?;
    if json_out {
        return print_json(&json!({ "status": status, "accounts": accounts["accounts"] }));
    }
    let passthrough_suffix = if status["passthrough"] == true {
        "  passthrough ON"
    } else {
        ""
    };
    println!(
        "{} {} ({})  v{}  policy {}  gen:seq {}:{}  accounts {}/{} active  affinity {}{}",
        api.base(),
        status["node_id"].as_str().unwrap_or("?"),
        status["role"].as_str().unwrap_or("?"),
        status["version"].as_str().unwrap_or("?"),
        status["policy"].as_str().unwrap_or("?"),
        status["generation"],
        status["seq"],
        status["accounts_active"],
        status["accounts_total"],
        status["affinity_count"],
        passthrough_suffix,
    );
    if let Some(warnings) = status["mirror_warnings"].as_array() {
        for w in warnings.iter().filter_map(Value::as_str) {
            println!("WARNING: {w}");
        }
    }
    if let Some(drift_line) = format_fleet_drift_summary(&status["fleet_versions"]) {
        println!("{drift_line}");
    }
    let now = chrono::Utc::now();
    println!(
        "{:<20} {:>6} {:>8} {:>8} {:<10} NOTE",
        "ACCOUNT", "CAP", "5H", "7D", "STATE"
    );
    for a in accounts["accounts"].as_array().into_iter().flatten() {
        let c = &a["config"];
        let q = &a["quota"];
        let in_cooldown = a["health"]["cooldown_until"]
            .as_str()
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .is_some_and(|dt| dt.with_timezone(&chrono::Utc) > now);
        let state = if c["enabled"] == false {
            "disabled".to_string()
        } else if in_cooldown {
            "cooldown".to_string()
        } else {
            "ready".to_string()
        };
        let mut note = match &a["override"] {
            Value::Object(o) => format!(
                "{} until {}",
                o.get("kind").and_then(Value::as_str).unwrap_or("?"),
                o.get("expires_at").and_then(Value::as_str).unwrap_or("?")
            ),
            _ if in_cooldown => a["health"]["cooldown_reason"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            _ => String::new(),
        };
        let tags = tags_of(&c["tags"]);
        if !tags.is_empty() {
            note = format!("[{}] {note}", tags.join(", "));
        }
        println!(
            "{:<20} {:>6} {:>8} {:>8} {:<10} {}",
            c["id"].as_str().unwrap_or("?"),
            c["capacity_weight"],
            pct(&q["session_5h"]["utilization"]),
            pct(&q["weekly_7d"]["utilization"]),
            state,
            note
        );
    }
    Ok(())
}

// ----- forecast & telemetry -----------------------------------------------------------

pub async fn forecast(
    config_path: &Path,
    provider: Option<&str>,
    json_out: bool,
    url: Option<&str>,
) -> Result<()> {
    let config = load_config(config_path)?;
    let api = Api::new(&config, url)?;
    let path = match provider.map(str::trim).filter(|p| !p.is_empty()) {
        Some(p) => format!("/forecast?provider={}", segment(p)),
        None => "/forecast".to_string(),
    };
    let f = api.get(&path).await?;
    if json_out {
        return print_json(&f);
    }

    let remaining = f["overall_remaining_pct"]
        .as_f64()
        .map_or_else(|| "—".to_string(), |r| format!("{r:.1}%"));
    let status = match f["status"].as_str().unwrap_or("healthy") {
        "will_run_dry" => "WILL RUN DRY",
        "tight" => "TIGHT",
        _ => "HEALTHY",
    };
    let runway = f["runway_hours"]
        .as_f64()
        .map_or_else(|| "idle".to_string(), fmt_hours);
    let burn = f["pool_burn_pct_per_hour"].as_f64().unwrap_or(0.0);

    println!(
        "Pool fuel gauge: {remaining} remaining  [{status}]  burn {burn:.2}%/h  runway {runway}"
    );
    if let Some(summary) = f["summary"].as_str() {
        println!("  {summary}");
    }
    if let (Some(label), Some(secs)) = (
        f["next_refill_label"].as_str(),
        f["next_refill_in_secs"].as_i64(),
    ) {
        let gain = f["next_refill_gain_pct"]
            .as_f64()
            .map(|g| format!(" (+{g:.1}%)"))
            .unwrap_or_default();
        println!("  Next refill: {label} in {}{gain}", fmt_secs(secs));
    }

    let accounts = f["accounts"].as_array().cloned().unwrap_or_default();
    if !accounts.is_empty() {
        println!();
        println!(
            "{:<20} {:>6} {:>8} {:>9} {:>8} {:>11} WARNING",
            "ACCOUNT", "CAP", "REM", "BURN/H", "RESET", "PROJ UNUSED"
        );
        for a in &accounts {
            let rem = a["weekly_remaining_pct"]
                .as_f64()
                .map_or_else(|| "—".to_string(), |r| format!("{r:.1}%"));
            let reset = a["hours_until_reset"]
                .as_f64()
                .map_or_else(|| "—".to_string(), fmt_hours);
            let proj = a["projected_unused_at_reset_pct"]
                .as_f64()
                .map_or_else(|| "—".to_string(), |p| format!("{p:.1}%"));
            let warn = if a["expiry_waste_warning"] == true {
                "expiring unused quota"
            } else {
                ""
            };
            println!(
                "{:<20} {:>6.1} {:>8} {:>8.2}% {:>8} {:>11} {warn}",
                a["account_id"].as_str().unwrap_or("?"),
                a["capacity_weight"].as_f64().unwrap_or(0.0),
                rem,
                a["burn_pct_per_hour"].as_f64().unwrap_or(0.0),
                reset,
                proj
            );
        }
    }
    Ok(())
}

pub async fn telemetry(config_path: &Path, json_out: bool, url: Option<&str>) -> Result<()> {
    let config = load_config(config_path)?;
    let api = Api::new(&config, url)?;
    let t = api.get("/telemetry").await?;
    if json_out {
        return print_json(&t);
    }

    let totals = &t["totals"];
    let ttft = totals["ttft_ms_ewma"]
        .as_f64()
        .map_or_else(|| "—".to_string(), |ms| format!("{ms:.0}ms"));
    println!(
        "Requests: {}  Cache hit: {}  Cache savings: {}  API-equiv cost: {}  Cache busts: {}  TTFT: {}",
        totals["requests_total"].as_u64().unwrap_or(0),
        fmt_ratio_pct(&t["cache_hit_rate"]),
        fmt_usd(&totals["estimated_cache_savings_usd"]),
        fmt_usd(&totals["estimated_api_cost_usd"]),
        totals["cache_busts"].as_u64().unwrap_or(0),
        ttft,
    );

    let accounts = t["accounts"].as_array().cloned().unwrap_or_default();
    if !accounts.is_empty() {
        println!();
        println!(
            "{:<20} {:>7} {:>10} {:>6} {:>10} {:>9} {:>9}",
            "ACCOUNT", "CFG CAP", "OBS CAP", "REQS", "CACHE HIT", "SAVINGS", "COST"
        );
        for a in &accounts {
            let obs = a["calibration"]["observed_weight"]
                .as_f64()
                .map_or_else(|| "—".to_string(), |w| format!("obs {w:.1}×"));
            let m = &a["metrics"];
            println!(
                "{:<20} {:>6.1}× {:>10} {:>6} {:>10} {:>9} {:>9}",
                a["account_id"].as_str().unwrap_or("?"),
                a["configured_capacity"].as_f64().unwrap_or(0.0),
                obs,
                m["requests_total"].as_u64().unwrap_or(0),
                fmt_ratio_pct(&a["cache_hit_rate"]),
                fmt_usd(&m["estimated_cache_savings_usd"]),
                fmt_usd(&m["estimated_api_cost_usd"]),
            );
        }
    }

    let clients = t["clients"].as_array().cloned().unwrap_or_default();
    if !clients.is_empty() {
        println!();
        println!(
            "{:<18} {:<20} {:>6} {:>9} {:>10} {:>9} LAST ACCOUNT",
            "CLIENT", "SCOPE", "REQS", "TOKENS", "CACHE HIT", "COST"
        );
        for c in &clients {
            println!(
                "{:<18} {:<20} {:>6} {:>9} {:>10} {:>9} {}",
                c["client_name"].as_str().unwrap_or("?"),
                c["scope_summary"].as_str().unwrap_or("all"),
                c["requests_total"].as_u64().unwrap_or(0),
                fmt_tokens(c["tokens_total"].as_u64().unwrap_or(0)),
                fmt_ratio_pct(&c["cache_hit_rate"]),
                fmt_usd(&c["estimated_api_cost_usd"]),
                c["last_account"].as_str().unwrap_or("—"),
            );
        }
    }
    Ok(())
}

pub async fn sensors(
    config_path: &Path,
    refresh: bool,
    json_out: bool,
    url: Option<&str>,
) -> Result<()> {
    let config = load_config(config_path)?;
    let api = Api::new(&config, url)?;
    let resp = if refresh {
        api.post("/sensors/refresh", &json!({})).await?
    } else {
        api.get("/sensors").await?
    };
    if json_out {
        return print_json(&resp);
    }

    let list = resp["sensors"].as_array().cloned().unwrap_or_default();
    if list.is_empty() {
        println!(
            "no external CLI sensors enabled (configure [sensors.antigravity] in config.toml)"
        );
        return Ok(());
    }

    for (idx, s) in list.iter().enumerate() {
        if idx > 0 {
            println!();
        }
        let label = s["label"]
            .as_str()
            .or_else(|| s["id"].as_str())
            .unwrap_or("sensor");
        let status = s["status"].as_str().unwrap_or("unknown");
        let overall = s["overall_remaining_pct"]
            .as_f64()
            .map_or_else(String::new, |pct| format!("  {pct:.1}% left"));
        println!("{label}  [{status}]{overall}");
        if let Some(err_msg) = s["error"].as_str().filter(|e| !e.trim().is_empty()) {
            println!("  error: {err_msg}");
        }
        let buckets = s["buckets"].as_array().cloned().unwrap_or_default();
        if !buckets.is_empty() {
            println!("  {:<26} {:>9}  RESET", "BUCKET", "LEFT");
            for b in &buckets {
                let name = b["name"].as_str().unwrap_or("?");
                let left = b["remaining_pct"]
                    .as_f64()
                    .map_or_else(|| "—".to_string(), |p| format!("{p:.1}%"));
                let reset = b["reset_hint"]
                    .as_str()
                    .or_else(|| b["reset_at"].as_str())
                    .unwrap_or("—");
                println!("  {name:<26} {left:>9}  {reset}");
            }
        } else if let Some(summary) = s["raw_summary"].as_str().filter(|v| !v.trim().is_empty()) {
            let first_line = summary.lines().next().unwrap_or_default().trim();
            if !first_line.is_empty() {
                println!("  {first_line}");
            }
        }
    }
    Ok(())
}

// ----- route ----------------------------------------------------------------------------

pub async fn route_explain(
    config_path: &Path,
    model: &str,
    provider: &str,
    client: Option<&str>,
    json_out: bool,
) -> Result<()> {
    let config = load_config(config_path)?;
    let api = Api::new(&config, None)?;
    let mut path = format!(
        "/route/explain?provider={}&model={}",
        segment(provider),
        segment(model)
    );
    if let Some(client) = client {
        path.push_str(&format!("&client={}", segment(client)));
    }
    let ex = api.get(&path).await?;
    if json_out {
        return print_json(&ex);
    }
    println!(
        "{} → {}  ({}){}",
        model,
        ex["selected"].as_str().unwrap_or("no eligible account"),
        ex["policy"].as_str().unwrap_or("?"),
        client
            .map(|c| format!("  as client key {c}"))
            .unwrap_or_default()
    );
    if let Some(reason) = ex["selection_reason"].as_str() {
        println!("  {reason}");
    }
    for c in ex["candidates"].as_array().into_iter().flatten() {
        let marker = if c["account_id"] == ex["selected"] {
            "*"
        } else {
            " "
        };
        let detail = c["excluded_reason"]
            .as_str()
            .map(|r| format!("excluded: {r}"))
            .unwrap_or_else(|| c["rationale"].as_str().unwrap_or_default().to_string());
        println!(
            "{marker} {:<20} score {:>10.3}  {}",
            c["account_id"].as_str().unwrap_or("?"),
            c["score"].as_f64().unwrap_or(0.0),
            detail
        );
    }
    Ok(())
}

pub async fn route_policy(config_path: &Path, policy: &str) -> Result<()> {
    let config = load_config(config_path)?;
    let r = Api::new(&config, None)?
        .put("/route/policy", &json!({ "policy": policy }))
        .await?;
    println!("routing policy: {}", r["policy"].as_str().unwrap_or(policy));
    Ok(())
}

pub async fn route_override(
    config_path: &Path,
    account: &str,
    kind: &str,
    duration: &str,
) -> Result<()> {
    let secs = parse_duration(duration)?;
    let config = load_config(config_path)?;
    let r = Api::new(&config, None)?
        .post(
            "/route/override",
            &json!({ "account_id": account, "kind": kind, "duration_secs": secs }),
        )
        .await?;
    println!(
        "{kind} {account} until {}",
        r["expires_at"].as_str().unwrap_or("?")
    );
    Ok(())
}

pub async fn route_clear(config_path: &Path, account: &str) -> Result<()> {
    let config = load_config(config_path)?;
    let r = Api::new(&config, None)?
        .delete(&format!("/route/override/{}", segment(account)))
        .await?;
    if r["cleared"] == true {
        println!("cleared override on {account}");
    } else {
        println!("{account} had no active override");
    }
    Ok(())
}

// ----- keys -----------------------------------------------------------------------------

/// Uses the running hub when there is one, so the daemon's in-memory key ring stays
/// authoritative; otherwise edits the store directly.
async fn hub_api(config: &SwitchgearConfig) -> Result<Option<Api>> {
    if local_hub(config).await.is_some() {
        Ok(Some(Api::new(config, None)?))
    } else {
        Ok(None)
    }
}

pub async fn keys_mint(config_path: &Path, name: &str, scope: ClientKeyScope) -> Result<()> {
    let config = load_config(config_path)?;
    let key = match hub_api(&config).await? {
        Some(api) => {
            let mut body = json!({
                "name": name,
                "allowed_accounts": scope.allowed_accounts,
                "allowed_tags": scope.allowed_tags,
                "background": scope.background,
                "paused": scope.paused,
            });
            if let Some(limit) = scope.max_requests_per_hour {
                body["max_requests_per_hour"] = json!(limit);
            }
            if let Some(limit) = scope.max_tokens_per_hour {
                body["max_tokens_per_hour"] = json!(limit);
            }
            let mut r = api.post("/keys", &body).await?;
            take_secret_field(&mut r, "key").unwrap_or_else(|| SecretString::new(""))
        }
        None => {
            refuse_key_edit_on_standby(&config)?;
            open_store(&config)?.mint_client_key_with_scope(name, scope.clone())?
        }
    };
    if key.is_empty() {
        return err("the hub did not return a key");
    }
    if stdout_is_terminal() {
        eprintln!(
            "client key {name:?} [{}] (shown once; store it in your client's config):",
            scope.summary()
        );
    }
    println!("{}", key.expose_secret());
    Ok(())
}

pub async fn keys_pause(config_path: &Path, name: &str, paused: bool) -> Result<()> {
    let config = load_config(config_path)?;
    match hub_api(&config).await? {
        Some(api) => {
            api.patch(
                &format!("/keys/{}", segment(name)),
                &json!({ "paused": paused }),
            )
            .await?;
        }
        None => {
            refuse_key_edit_on_standby(&config)?;
            let store = open_existing_store(&config)?;
            let Some(mut scope) = store.client_key_scope(name) else {
                return err(format!("no client key named {name:?}"));
            };
            scope.paused = paused;
            store.update_client_key_scope(name, scope)?;
        }
    }
    println!("{} {name}", if paused { "paused" } else { "unpaused" });
    Ok(())
}

pub struct KeyLimitsArgs {
    pub background: Option<bool>,
    pub max_req_per_hour: Option<u64>,
    pub clear_max_req: bool,
    pub max_tokens_per_hour: Option<u64>,
    pub clear_max_tokens: bool,
}

pub async fn keys_limits(config_path: &Path, name: &str, args: KeyLimitsArgs) -> Result<()> {
    if args.background.is_none()
        && args.max_req_per_hour.is_none()
        && !args.clear_max_req
        && args.max_tokens_per_hour.is_none()
        && !args.clear_max_tokens
    {
        return err(
            "specify at least one limit flag (--background, --max-req-per-hour, --clear-max-req, --max-tokens-per-hour, or --clear-max-tokens)",
        );
    }
    let config = load_config(config_path)?;
    let summary = match hub_api(&config).await? {
        Some(api) => {
            let mut body = serde_json::Map::new();
            if let Some(bg) = args.background {
                body.insert("background".into(), json!(bg));
            }
            if args.clear_max_req {
                body.insert("max_requests_per_hour".into(), Value::Null);
                body.insert("clear_max_requests_per_hour".into(), json!(true));
            } else if let Some(limit) = args.max_req_per_hour {
                body.insert("max_requests_per_hour".into(), json!(limit));
            }
            if args.clear_max_tokens {
                body.insert("max_tokens_per_hour".into(), Value::Null);
                body.insert("clear_max_tokens_per_hour".into(), json!(true));
            } else if let Some(limit) = args.max_tokens_per_hour {
                body.insert("max_tokens_per_hour".into(), json!(limit));
            }
            let r = api
                .patch(&format!("/keys/{}", segment(name)), &Value::Object(body))
                .await?;
            let scope: ClientKeyScope =
                serde_json::from_value(r["scope"].clone()).unwrap_or_default();
            scope.summary()
        }
        None => {
            refuse_key_edit_on_standby(&config)?;
            let store = open_existing_store(&config)?;
            let Some(mut scope) = store.client_key_scope(name) else {
                return err(format!("no client key named {name:?}"));
            };
            if let Some(bg) = args.background {
                scope.background = bg;
            }
            if args.clear_max_req {
                scope.max_requests_per_hour = None;
            } else if let Some(limit) = args.max_req_per_hour {
                scope.max_requests_per_hour = Some(limit);
            }
            if args.clear_max_tokens {
                scope.max_tokens_per_hour = None;
            } else if let Some(limit) = args.max_tokens_per_hour {
                scope.max_tokens_per_hour = Some(limit);
            }
            store.update_client_key_scope(name, scope)?.summary()
        }
    };
    println!("{name}  [{summary}]");
    Ok(())
}

/// Client keys replicate from the Primary; a key minted or revoked in a Standby's store
/// would be overwritten (or fork the registry) when the Primary replicates.
fn refuse_key_edit_on_standby(config: &SwitchgearConfig) -> Result<()> {
    if config.cluster.role == ClusterRole::Standby {
        return err("mint and revoke client keys on the primary hub; it replicates them here");
    }
    Ok(())
}

/// Names and scopes of client keys. Never values.
pub fn key_summaries_from_store(store: &FileStore) -> Vec<(String, ClientKeyScope)> {
    store.client_key_summaries()
}

/// Reads `GET /keys`: `entries` when the hub has them, else the bare `keys` names
/// (an older hub, whose keys are all unrestricted).
fn key_summaries_from_api(body: &Value) -> Vec<(String, ClientKeyScope)> {
    if let Some(entries) = body["entries"].as_array() {
        return entries
            .iter()
            .filter_map(|e| {
                let name = e["name"].as_str()?.to_string();
                let scope = serde_json::from_value(e["scope"].clone()).unwrap_or_default();
                Some((name, scope))
            })
            .collect();
    }
    tags_of(&body["keys"])
        .into_iter()
        .map(|n| (n, ClientKeyScope::default()))
        .collect()
}

/// `name  [scope]` lines (plus breaker badges/caps when set), names padded to a common width.
pub fn render_key_list(keys: &[(String, ClientKeyScope)]) -> Vec<String> {
    let rows: Vec<KeyListRow> = keys
        .iter()
        .map(|(name, scope)| KeyListRow {
            name: name.clone(),
            scope: scope.clone(),
            requests_1h: 0,
            tokens_1h: 0,
            tripped: None,
            live_metrics: false,
            versions: Vec::new(),
        })
        .collect();
    render_key_rows(&rows)
}

struct KeyListRow {
    name: String,
    scope: ClientKeyScope,
    requests_1h: u64,
    tokens_1h: u64,
    tripped: Option<String>,
    live_metrics: bool,
    versions: Vec<ComponentVersionStatus>,
}

fn format_fleet_drift_summary(fleet_versions: &Value) -> Option<String> {
    let behind_total = fleet_versions["behind_total"].as_u64().unwrap_or(0);
    if behind_total == 0 {
        return None;
    }
    let parts: Vec<String> = fleet_versions["components"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| c["behind_count"].as_u64().unwrap_or(0) > 0)
        .filter_map(|c| {
            let comp = c["component"].as_str()?;
            let latest = c["latest_version"].as_str()?;
            let on = c["latest_on"].as_str()?;
            let behind = c["behind_count"].as_u64().unwrap_or(0);
            Some(format!("{comp} ({behind} behind ↑ {latest} on {on})"))
        })
        .collect();
    if parts.is_empty() {
        return None;
    }
    Some(format!("Fleet drift: {}", parts.join(", ")))
}

fn format_version_tag(v: &ComponentVersionStatus) -> String {
    if v.behind {
        match (v.latest_in_fleet.as_deref(), v.latest_on.as_deref()) {
            (Some(latest), Some(on)) => {
                format!("{} {} ↑ {} ({on})", v.component, v.version, latest)
            }
            (Some(latest), None) => format!("{} {} ↑ {}", v.component, v.version, latest),
            _ => format!("{} {}", v.component, v.version),
        }
    } else {
        format!("{} {}", v.component, v.version)
    }
}

fn scope_visibility_summary(scope: &ClientKeyScope) -> String {
    if scope.is_unrestricted() {
        return "all".to_string();
    }
    let mut parts = Vec::new();
    if !scope.allowed_accounts.is_empty() {
        let ids: Vec<&str> = scope
            .allowed_accounts
            .iter()
            .map(AccountId::as_str)
            .collect();
        parts.push(format!("accounts: {}", ids.join(", ")));
    }
    if !scope.allowed_tags.is_empty() {
        parts.push(format!("tags: {}", scope.allowed_tags.join(", ")));
    }
    parts.join("; ")
}

fn key_rows_from_api(body: &Value) -> Vec<KeyListRow> {
    if let Some(entries) = body["entries"].as_array() {
        return entries
            .iter()
            .filter_map(|e| {
                let name = e["name"].as_str()?.to_string();
                let mut scope: ClientKeyScope =
                    serde_json::from_value(e["scope"].clone()).unwrap_or_default();
                if let Some(paused) = e["paused"].as_bool() {
                    scope.paused = paused;
                }
                if let Some(bg) = e["background"].as_bool() {
                    scope.background = bg;
                }
                if let Some(cap) = e["max_requests_per_hour"].as_u64() {
                    scope.max_requests_per_hour = Some(cap);
                }
                if let Some(cap) = e["max_tokens_per_hour"].as_u64() {
                    scope.max_tokens_per_hour = Some(cap);
                }
                let live_metrics = e.get("requests_1h").is_some() || e.get("tokens_1h").is_some();
                let versions: Vec<ComponentVersionStatus> =
                    serde_json::from_value(e["versions"].clone()).unwrap_or_default();
                Some(KeyListRow {
                    name,
                    scope,
                    requests_1h: e["requests_1h"].as_u64().unwrap_or(0),
                    tokens_1h: e["tokens_1h"].as_u64().unwrap_or(0),
                    tripped: e["tripped"].as_str().map(str::to_string),
                    live_metrics,
                    versions,
                })
            })
            .collect();
    }
    key_summaries_from_api(body)
        .into_iter()
        .map(|(name, scope)| KeyListRow {
            name,
            scope,
            requests_1h: 0,
            tokens_1h: 0,
            tripped: None,
            live_metrics: false,
            versions: Vec::new(),
        })
        .collect()
}

fn render_key_rows(rows: &[KeyListRow]) -> Vec<String> {
    let width = rows.iter().map(|r| r.name.len()).max().unwrap_or(0);
    rows.iter()
        .map(|row| {
            let mut line = format!(
                "{:<width$}  [{}]",
                row.name,
                scope_visibility_summary(&row.scope)
            );
            if row.scope.paused {
                line.push_str("  PAUSED");
            }
            if row.scope.background {
                line.push_str("  BG");
            }
            if row.live_metrics
                || row.scope.max_requests_per_hour.is_some()
                || row.scope.max_tokens_per_hour.is_some()
            {
                let req_part = match row.scope.max_requests_per_hour {
                    Some(limit) => format!("{}/{limit} req/h", row.requests_1h),
                    None => format!("{} req/h", row.requests_1h),
                };
                let tok_part = match row.scope.max_tokens_per_hour {
                    Some(limit) => {
                        format!("{}/{} tok/h", fmt_tokens(row.tokens_1h), fmt_tokens(limit))
                    }
                    None => format!("{} tok/h", fmt_tokens(row.tokens_1h)),
                };
                line.push_str(&format!("  1h: {req_part}, {tok_part}"));
            }
            if let Some(reason) = &row.tripped
                && !row.scope.paused
            {
                line.push_str(&format!("  TRIPPED({reason})"));
            }
            if !row.versions.is_empty() {
                let tags: Vec<String> = row.versions.iter().map(format_version_tag).collect();
                line.push_str(&format!("  [{}]", tags.join(", ")));
            }
            line
        })
        .collect()
}

pub async fn keys_list(config_path: &Path, json_out: bool) -> Result<()> {
    let config = load_config(config_path)?;
    match hub_api(&config).await? {
        Some(api) => {
            let body = api.get("/keys").await?;
            if json_out {
                return print_json(&body);
            }
            let rows = key_rows_from_api(&body);
            if rows.is_empty() {
                eprintln!("no client keys; mint one with `switchgear keys mint <name>`");
            }
            for line in render_key_rows(&rows) {
                println!("{line}");
            }
        }
        None => {
            let keys = key_summaries_from_store(&open_existing_store(&config)?);
            if json_out {
                let names: Vec<&str> = keys.iter().map(|(n, _)| n.as_str()).collect();
                let entries: Vec<Value> = keys
                    .iter()
                    .map(|(name, scope)| {
                        json!({
                            "name": name,
                            "scope": scope,
                            "paused": scope.paused,
                            "background": scope.background,
                            "max_requests_per_hour": scope.max_requests_per_hour,
                            "max_tokens_per_hour": scope.max_tokens_per_hour,
                            "requests_1h": 0,
                            "tokens_1h": 0,
                            "tripped": Value::Null,
                        })
                    })
                    .collect();
                return print_json(&json!({ "keys": names, "entries": entries }));
            }
            if keys.is_empty() {
                eprintln!("no client keys; mint one with `switchgear keys mint <name>`");
            }
            for line in render_key_list(&keys) {
                println!("{line}");
            }
        }
    }
    Ok(())
}

// ----- capacity oracle recommend ------------------------------------------------------

pub struct RecommendArgs {
    pub role: String,
    pub exclude_providers: Vec<String>,
    pub exclude_models: Vec<String>,
    pub client: Option<String>,
    pub background: bool,
    pub json: bool,
    pub url: Option<String>,
}

pub async fn recommend(config_path: &Path, args: RecommendArgs) -> Result<()> {
    let config = load_config(config_path)?;
    let api = Api::new(&config, args.url.as_deref())?;
    let mut body = json!({
        "role": args.role,
        "exclude_providers": args.exclude_providers,
        "exclude_models": args.exclude_models,
    });
    if let Some(client) = args.client.as_deref() {
        body["client_key"] = json!(client);
    }
    if args.background {
        body["background"] = json!(true);
    }
    let rec = api.post("/recommend", &body).await?;
    if args.json {
        return print_json(&rec);
    }

    let role = rec["role"].as_str().unwrap_or(&args.role);
    if let Some(win) = rec["recommended"].as_object() {
        let provider = win.get("provider").and_then(Value::as_str).unwrap_or("?");
        let model = win.get("model").and_then(Value::as_str).unwrap_or("?");
        let score = win.get("score").and_then(Value::as_f64).unwrap_or(0.0);
        let acct = win
            .get("account_id")
            .and_then(Value::as_str)
            .map(|a| format!("  account {a}"))
            .unwrap_or_default();
        let weekly = win
            .get("weekly_remaining_pct")
            .and_then(Value::as_f64)
            .map(|p| format!("  7d {p:.1}%"))
            .unwrap_or_default();
        let reset = win
            .get("hours_to_reset")
            .and_then(Value::as_f64)
            .map(|h| format!("  reset {}", fmt_hours(h)))
            .unwrap_or_default();
        println!("{role} → {provider}/{model}{acct}  score {score:.1}{weekly}{reset}");
        if let Some(why) = win.get("rationale").and_then(Value::as_str)
            && !why.is_empty()
        {
            println!("  {why}");
        }
    } else {
        println!("{role} → no eligible candidate");
    }

    let candidates = rec["candidates"].as_array().cloned().unwrap_or_default();
    if !candidates.is_empty() {
        let win_prov = rec["recommended"]["provider"].as_str();
        let win_model = rec["recommended"]["model"].as_str();
        println!();
        for c in &candidates {
            let prov = c["provider"].as_str().unwrap_or("?");
            let model = c["model"].as_str().unwrap_or("?");
            let eligible = c["eligible"] == true;
            let marker = if eligible && win_prov == Some(prov) && win_model == Some(model) {
                "*"
            } else {
                " "
            };
            let target = format!("{prov}/{model}");
            let score = c["score"].as_f64().unwrap_or(0.0);
            let why = c["rationale"].as_str().unwrap_or_default();
            println!("{marker} {target:<32} score {:>8.1}  {why}", score);
        }
    }
    Ok(())
}

// ----- accounts -----------------------------------------------------------------------

/// Replaces an account's tags (`tags` empty clears them), through the running hub when
/// there is one.
pub struct AddKeyArgs {
    pub provider: String,
    pub label: String,
    pub base_url: Option<String>,
    pub capacity: Option<f64>,
    pub allow_overage: bool,
    pub tags: Vec<String>,
    pub api_key_stdin: bool,
}

pub(crate) fn parse_provider_arg(raw: &str) -> Result<ProviderKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "anthropic" | "claude" => Ok(ProviderKind::Anthropic),
        "openai" | "codex" => Ok(ProviderKind::OpenAi),
        "gemini" | "google" => Ok(ProviderKind::Gemini),
        "xai" | "grok" => Ok(ProviderKind::Xai),
        "openrouter" => Ok(ProviderKind::OpenRouter),
        "vercel" => Ok(ProviderKind::Vercel),
        "typesafe" | "jev" => Ok(ProviderKind::Typesafe),
        "openai-compat" | "openai_compat" | "custom" => Ok(ProviderKind::OpenAiCompat),
        other => err(format!(
            "unknown provider {other:?} (expected anthropic, openai, gemini, xai, openrouter, vercel, typesafe, or openai-compat)"
        )),
    }
}

pub(crate) fn validate_base_url_arg(raw: Option<String>) -> Result<Option<String>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
        return err("--base-url must start with http:// or https://");
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|e| crate::util::CliError(format!("invalid --base-url: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return err("--base-url must use http:// or https://");
    }
    if parsed.host_str().is_none() {
        return err("--base-url must include a host");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return err("--base-url must not embed credentials");
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return err("--base-url must not contain query parameters or fragments");
    }
    Ok(Some(trimmed.trim_end_matches('/').to_string()))
}

pub async fn accounts_add_key(config_path: &Path, args: AddKeyArgs) -> Result<()> {
    let config = load_config(config_path)?;
    match config.cluster.role {
        ClusterRole::Edge => {
            return err("accounts live on hubs; run `switchgear accounts add-key` on the primary");
        }
        ClusterRole::Standby => {
            return err("add accounts on the primary hub; it replicates them to this standby");
        }
        _ => {}
    }
    let provider = parse_provider_arg(&args.provider)?;
    let label = args.label.trim();
    if label.is_empty() {
        return err("--label must not be empty");
    }
    let id = sanitize_id(label);
    if id.is_empty() {
        return err("--label must contain letters or digits");
    }
    let capacity = args.capacity.unwrap_or(1.0);
    if !capacity.is_finite() || capacity <= 0.0 {
        return err("--capacity must be a positive number");
    }
    let base_url = validate_base_url_arg(args.base_url)?;

    let key = if args.api_key_stdin || !stdin_is_terminal() {
        read_stdin_secret("API key")?
    } else {
        prompt_secret_line("Paste API key: ", "API key")?
    };

    let account_id = match hub_api(&config).await? {
        Some(api) => {
            let mut body = json!({
                "provider": provider.as_str(),
                "label": label,
                "api_key": key.expose_secret(),
                "capacity_weight": capacity,
                "allow_overage": args.allow_overage,
                "tags": args.tags,
            });
            if let Some(url) = &base_url {
                body["base_url"] = json!(url);
            }
            let sent = api.post("/accounts/api-key", &body).await;
            wipe_json(&mut body);
            let record = sent?;
            record["config"]["id"].as_str().unwrap_or(&id).to_string()
        }
        None => {
            let store = open_store(&config)?;
            let account_id = AccountId::new(id.clone());
            if store.get_account(&account_id).is_some() {
                return err(format!("account {id} already exists"));
            }
            let account = AccountConfig {
                id: account_id.clone(),
                provider,
                label: label.to_string(),
                email: None,
                capacity_weight: capacity,
                priority: 100,
                allow_overage: args.allow_overage,
                enabled: true,
                has_session_limit: None,
                tags: args.tags,
                base_url,
            };
            store.upsert_account(account)?;
            store.update_credentials(&account_id, AccountCredentials::ApiKey(key))?;
            id
        }
    };
    println!(
        "added API-key account {account_id} ({label}) [{}]",
        provider.as_str()
    );
    Ok(())
}

/// Maximum accepted size for a Codex CLI `auth.json` payload (256 KiB).
const MAX_CODEX_AUTH_JSON_BYTES: usize = 256 * 1024;

pub struct ImportCodexArgs {
    pub label: String,
    pub capacity: Option<f64>,
    pub allow_overage: bool,
    pub tags: Vec<String>,
    pub stdin: bool,
    pub file: Option<PathBuf>,
}

fn read_codex_auth_json(stdin: bool, file: Option<&Path>) -> Result<Value> {
    let raw = if stdin {
        let mut buf = String::new();
        let read = std::io::stdin()
            .lock()
            .take((MAX_CODEX_AUTH_JSON_BYTES + 1) as u64)
            .read_to_string(&mut buf);
        let secret = SecretString::new(buf);
        read?;
        if secret.expose_secret().len() > MAX_CODEX_AUTH_JSON_BYTES {
            return err("Codex auth JSON on stdin exceeds 256 KiB limit");
        }
        secret
    } else {
        let path = match file {
            Some(p) => expand(p)?,
            None => home()?.join(".codex/auth.json"),
        };
        let meta = std::fs::metadata(&path)
            .map_err(|e| crate::util::CliError(format!("cannot read {}: {e}", path.display())))?;
        if meta.len() > MAX_CODEX_AUTH_JSON_BYTES as u64 {
            return err(format!(
                "{} exceeds 256 KiB limit for Codex auth.json",
                path.display()
            ));
        }
        let buf = std::fs::read_to_string(&path)
            .map_err(|e| crate::util::CliError(format!("cannot read {}: {e}", path.display())))?;
        SecretString::new(buf)
    };

    let trimmed = raw.expose_secret().trim();
    if trimmed.is_empty() {
        return err("Codex auth JSON input is empty");
    }
    let parsed: Value = serde_json::from_str(trimmed)
        .map_err(|_| crate::util::CliError("invalid JSON in Codex auth input".into()))?;
    if !parsed.is_object() {
        return err("Codex auth JSON must be a JSON object");
    }
    Ok(parsed)
}

pub async fn accounts_import_codex(config_path: &Path, args: ImportCodexArgs) -> Result<()> {
    let config = load_config(config_path)?;
    match config.cluster.role {
        ClusterRole::Edge => {
            return err(
                "accounts live on hubs; run `switchgear accounts import-codex` on the primary",
            );
        }
        ClusterRole::Standby => {
            return err("import accounts on the primary hub; it replicates them to this standby");
        }
        _ => {}
    }
    let label = args.label.trim();
    if label.is_empty() {
        return err("--label must not be empty");
    }
    let id = sanitize_id(label);
    if id.is_empty() {
        return err("--label must contain letters or digits");
    }
    let capacity = args.capacity.unwrap_or(1.0);
    if !capacity.is_finite() || capacity <= 0.0 {
        return err("--capacity must be a positive number");
    }

    let mut auth_json = read_codex_auth_json(args.stdin, args.file.as_deref())?;

    let account_id = match hub_api(&config).await? {
        Some(api) => {
            let mut body = json!({
                "label": label,
                "auth_json": auth_json.take(),
                "capacity_weight": capacity,
            });
            if args.allow_overage {
                body["allow_overage"] = json!(true);
            }
            if !args.tags.is_empty() {
                body["tags"] = json!(args.tags);
            }
            let sent = api.post("/accounts/import-codex", &body).await;
            wipe_json(&mut body);
            let record = sent?;
            record["config"]["id"].as_str().unwrap_or(&id).to_string()
        }
        None => {
            let parsed = parse_codex_auth_json(&auth_json);
            wipe_json(&mut auth_json);
            let parsed = parsed.map_err(crate::util::CliError)?;
            let store = open_store(&config)?;
            let account = AccountConfig {
                id: AccountId::new(id.clone()),
                provider: ProviderKind::OpenAi,
                label: label.to_string(),
                email: parsed.email,
                capacity_weight: capacity,
                priority: 100,
                allow_overage: args.allow_overage,
                enabled: true,
                has_session_limit: None,
                tags: args.tags,
                base_url: None,
            };
            save_local(&store, account, AccountCredentials::OAuth(parsed.tokens))?;
            id
        }
    };
    println!("imported Codex OAuth account {account_id} ({label}) [openai]");
    Ok(())
}

pub async fn accounts_tag(config_path: &Path, id: &str, tags: Vec<String>) -> Result<()> {
    let config = load_config(config_path)?;
    let tags = match hub_api(&config).await? {
        Some(api) => {
            let r = api
                .post(
                    &format!("/accounts/{}/tags", segment(id)),
                    &json!({ "tags": tags }),
                )
                .await?;
            tags_of(&r["config"]["tags"])
        }
        None => {
            match config.cluster.role {
                ClusterRole::Edge => return err("accounts live on hubs; tag them on the primary"),
                ClusterRole::Standby => {
                    return err("tag accounts on the primary hub; it replicates them here");
                }
                _ => {}
            }
            open_existing_store(&config)?
                .set_account_tags(&AccountId::new(id), tags)?
                .config
                .tags
        }
    };
    if tags.is_empty() {
        println!("{id}: tags cleared");
    } else {
        println!("{id}: tags [{}]", tags.join(", "));
    }
    Ok(())
}

pub async fn keys_revoke(config_path: &Path, name: &str) -> Result<()> {
    let config = load_config(config_path)?;
    let revoked = match hub_api(&config).await? {
        Some(api) => api.delete(&format!("/keys/{}", segment(name))).await?["revoked"] == true,
        None => {
            refuse_key_edit_on_standby(&config)?;
            open_existing_store(&config)?.revoke_client_key(name)?
        }
    };
    println!(
        "{}",
        if revoked {
            format!("revoked {name}")
        } else {
            format!("no key named {name}")
        }
    );
    Ok(())
}

/// Prints the management key for pasting into the console. Refuses a terminal.
pub fn keys_management(config_path: &Path) -> Result<()> {
    if stdout_is_terminal() {
        return err(
            "refusing to print the management key to a terminal; pipe it, e.g. `switchgear keys management | pbcopy`",
        );
    }
    let config = load_config(config_path)?;
    let key = FileStore::read_management_key(crate::util::state_dir(&config)?)?;
    println!("{}", key.expose_secret());
    Ok(())
}

// ----- login ------------------------------------------------------------------------------

pub struct LoginArgs {
    pub no_browser: bool,
    pub label: Option<String>,
    pub email: Option<String>,
    pub capacity: Option<f64>,
    pub api_key_stdin: bool,
    /// Normalized tags; empty keeps an existing account's tags on re-login.
    pub tags: Vec<String>,
}

fn open_browser(url: &str) {
    let cmd = match std::env::consts::OS {
        "macos" => "open",
        _ => "xdg-open",
    };
    let _ = std::process::Command::new(cmd)
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

fn local_account_config(args: &LoginArgs, label: &str) -> Result<AccountConfig> {
    let id = sanitize_id(label);
    if id.is_empty() {
        return err("--label must contain letters or digits");
    }
    let capacity = args.capacity.unwrap_or(1.0);
    if !capacity.is_finite() || capacity <= 0.0 {
        return err("--capacity must be a positive number");
    }
    Ok(AccountConfig {
        id: AccountId::new(id),
        provider: ProviderKind::Anthropic,
        label: label.to_string(),
        email: args.email.clone(),
        capacity_weight: capacity,
        priority: 100,
        allow_overage: false,
        enabled: true,
        has_session_limit: None,
        tags: args.tags.clone(),
        base_url: None,
    })
}

fn save_local(store: &FileStore, config: AccountConfig, creds: AccountCredentials) -> Result<()> {
    let id = config.id.clone();
    let config = match store.get_account(&id) {
        Some(existing) => AccountConfig {
            enabled: existing.config.enabled,
            allow_overage: existing.config.allow_overage,
            has_session_limit: existing.config.has_session_limit,
            tags: if config.tags.is_empty() {
                existing.config.tags
            } else {
                config.tags
            },
            ..config
        },
        None => config,
    };
    store.upsert_account(config)?;
    store.update_credentials(&id, creds)?;
    Ok(())
}

pub async fn login_claude(config_path: &Path, args: LoginArgs) -> Result<()> {
    let config = load_config(config_path)?;
    if config.cluster.role == ClusterRole::Edge {
        return err("accounts live on hubs; run `switchgear login` on the primary hub");
    }
    if config.cluster.role == ClusterRole::Standby {
        return err("log in on the primary hub; it replicates accounts to this standby");
    }
    let label = args.label.clone().unwrap_or_else(|| "claude".to_string());
    let account = local_account_config(&args, &label)?;
    let api = hub_api(&config).await?;

    if args.api_key_stdin {
        let key = read_stdin_secret("API key")?;
        match api {
            Some(api) => {
                let mut body = json!({
                    "id": account.id, "label": label, "email": args.email,
                    "capacity": account.capacity_weight, "api_key": key.expose_secret(),
                });
                if !args.tags.is_empty() {
                    body["tags"] = json!(args.tags);
                }
                let sent = api.post("/accounts", &body).await;
                wipe_json(&mut body);
                sent?;
            }
            None => save_local(
                &open_store(&config)?,
                account.clone(),
                AccountCredentials::ApiKey(key),
            )?,
        }
        println!("added API-key account {} ({label})", account.id);
        return Ok(());
    }

    let prompt = "Paste the code shown after signing in: ";
    match api {
        Some(api) => {
            let start = api.post("/login/claude/start", &json!({})).await?;
            let url = start["authorize_url"].as_str().unwrap_or_default();
            eprintln!("Sign in to Claude in a browser:\n\n  {url}\n");
            if !args.no_browser {
                open_browser(url);
            }
            let code = prompt_secret_line(prompt, "code")?;
            let mut body = json!({
                "login_id": start["login_id"], "code": code.expose_secret(), "id": account.id,
                "label": label, "email": args.email, "capacity": account.capacity_weight,
            });
            if !args.tags.is_empty() {
                body["tags"] = json!(args.tags);
            }
            let sent = api.post("/login/claude/finish", &body).await;
            wipe_json(&mut body);
            sent?;
        }
        None => {
            let provider = AnthropicProvider::from_config(&config.providers.anthropic)?;
            let pkce = PkceChallenge::generate();
            let url = provider.authorize_url(&pkce)?;
            eprintln!("Sign in to Claude in a browser:\n\n  {url}\n");
            if !args.no_browser {
                open_browser(&url);
            }
            let code = prompt_secret_line(prompt, "code")?;
            let tokens = provider.exchange_code(code.expose_secret(), &pkce).await?;
            save_local(
                &open_store(&config)?,
                account.clone(),
                AccountCredentials::OAuth(tokens),
            )?;
        }
    }
    println!("signed in {} ({label})", account.id);
    Ok(())
}

// ----- peers ------------------------------------------------------------------------------

pub async fn peer_status(config_path: &Path, json_out: bool) -> Result<()> {
    let config = load_config(config_path)?;
    let api = Api::new(&config, None)?;
    let peers = api.get("/cluster/peers").await?;
    let status = api.get("/status").await?;
    let local = &peers["local"];
    if json_out {
        return print_json(&json!({
            "role": local["role"],
            "node_id": local["id"],
            "generation": local["generation"],
            "seq": local["seq"],
            "primary_url": peers["primary_url"],
            "policy": status["policy"],
            "peers": peers["peers"],
        }));
    }
    let local_ver = local["software_version"]
        .as_str()
        .or_else(|| status["version"].as_str());
    let latest_hub_ver = peers["hub_latest_version"].as_str();
    let latest_hub_on = peers["hub_latest_on"].as_str();
    let format_hub_ver = |ver: Option<&str>| -> String {
        let Some(v) = ver else {
            return "v?".to_string();
        };
        if let Some(latest) = latest_hub_ver
            && compare_versions(v, latest).is_some_and(std::cmp::Ordering::is_lt)
        {
            return match latest_hub_on {
                Some(on) => format!("v{v} ↑ v{latest} ({on})"),
                None => format!("v{v} ↑ v{latest}"),
            };
        }
        format!("v{v}")
    };
    println!(
        "{} ({})  {}  gen:seq {}:{}",
        local["id"].as_str().unwrap_or("?"),
        local["role"].as_str().unwrap_or("?"),
        format_hub_ver(local_ver),
        local["generation"],
        local["seq"]
    );
    let list = peers["peers"].as_array().cloned().unwrap_or_default();
    if list.is_empty() {
        println!("  no peers configured (standalone)");
    }
    for p in list {
        println!(
            "  {:<16} {:<8} {:<11} {:<10} gen:seq {}:{}  lag {}  {}",
            p["id"].as_str().unwrap_or("?"),
            p["role"].as_str().unwrap_or("?"),
            if p["reachable"] == true {
                "reachable"
            } else {
                "UNREACHABLE"
            },
            format_hub_ver(p["software_version"].as_str()),
            p["generation"],
            p["seq"],
            p["sync_lag_ms"]
                .as_u64()
                .map_or_else(|| "—".into(), |l| format!("{l}ms")),
            p["url"].as_str().unwrap_or_default()
        );
    }
    Ok(())
}

pub async fn peer_failback(config_path: &Path) -> Result<()> {
    let config = load_config(config_path)?;
    let r = Api::new(&config, None)?
        .post("/cluster/failback", &json!({}))
        .await?;
    println!(
        "{} (generation {})",
        r["message"].as_str().unwrap_or("failback complete"),
        r["generation"]
    );
    Ok(())
}

pub async fn peer_promote(config_path: &Path, hub_id: &str) -> Result<()> {
    let config = load_config(config_path)?;
    let r = Api::new(&config, None)?
        .post("/cluster/transfer", &json!({ "target_hub_id": hub_id }))
        .await?;
    if r["transferred"] == true {
        println!(
            "promoted {} to primary (from {}, generation {})",
            r["to_hub"].as_str().unwrap_or(hub_id),
            r["from_hub"].as_str().unwrap_or("?"),
            r["generation"]
        );
    } else {
        println!(
            "{}: {}",
            r["active_primary"].as_str().unwrap_or(hub_id),
            r["message"].as_str().unwrap_or("already primary")
        );
    }
    Ok(())
}

pub async fn peer_drill(config_path: &Path, json_out: bool) -> Result<()> {
    let config = load_config(config_path)?;
    let r = Api::new(&config, None)?
        .post("/cluster/drill", &json!({}))
        .await?;
    if json_out {
        return print_json(&r);
    }
    let ok = r["ok"] == true;
    let status = if ok { "PASS" } else { "FAIL" };
    let from = r["from_hub"].as_str().unwrap_or("?");
    let to = r["to_hub"].as_str().unwrap_or("?");
    let elapsed = r["elapsed_ms"].as_u64().unwrap_or(0);
    let detail = r["detail"].as_str().unwrap_or_default();
    println!("Failover drill [{status}]  {from} <-> {to}  {elapsed}ms");
    if !detail.is_empty() {
        println!("  {detail}");
    }
    if !ok {
        return err(if detail.is_empty() {
            "failover drill failed"
        } else {
            detail
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_list_names_and_scopes_never_values() {
        let dir = std::env::temp_dir().join(format!("sg-cli-keys-{}", std::process::id()));
        let store = FileStore::open_or_init(&dir, "node-k").unwrap();
        let a = store.mint_client_key("laptop").unwrap();
        let scope = parse_scope(&["acct-b,acct-a".into()], &[]).unwrap();
        let b = store
            .mint_client_key_with_scope("work-laptop", scope)
            .unwrap();
        let keys = key_summaries_from_store(&store);
        let lines = render_key_list(&keys);
        assert_eq!(
            lines,
            vec![
                "laptop       [all]".to_string(),
                "work-laptop  [accounts: acct-a, acct-b]".to_string(),
            ]
        );
        let rendered = format!("{lines:?}");
        assert!(!rendered.contains(a.expose_secret()));
        assert!(!rendered.contains(b.expose_secret()));
        assert!(!rendered.contains("sgk_"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn key_list_reads_entries_and_falls_back_to_names() {
        let body = json!({
            "keys": ["laptop", "work-laptop"],
            "entries": [
                { "name": "laptop", "scope": {} },
                { "name": "work-laptop", "scope": { "allowed_tags": ["work"] } },
            ],
        });
        let keys = key_summaries_from_api(&body);
        assert_eq!(keys[0], ("laptop".to_string(), ClientKeyScope::default()));
        assert_eq!(keys[1].1.allowed_tags, vec!["work".to_string()]);
        let old = key_summaries_from_api(&json!({ "keys": ["laptop"] }));
        assert_eq!(old, vec![("laptop".to_string(), ClientKeyScope::default())]);
    }

    #[test]
    fn scope_and_tag_flags_split_normalize_and_reject_blanks() {
        let scope = parse_scope(
            &["acct-a, acct-b".into(), "acct-a".into()],
            &["Work,ci".into(), "work".into()],
        )
        .unwrap();
        assert_eq!(
            scope.allowed_accounts,
            vec![AccountId::new("acct-a"), AccountId::new("acct-b")]
        );
        assert_eq!(
            scope.allowed_tags,
            vec!["ci".to_string(), "work".to_string()]
        );
        assert!(parse_scope(&[], &[]).unwrap().is_unrestricted());
        assert!(parse_scope(&[], &["work,".into()]).is_err());
        assert!(parse_scope(&[" ".into()], &[]).is_err());
        assert!(parse_tags(&["has space".into()], "--tag").is_err());
        assert_eq!(
            parse_tags(&["CI".into(), "work".into()], "--tag").unwrap(),
            vec!["ci".to_string(), "work".to_string()]
        );
    }

    #[test]
    fn login_account_defaults_guard_overage() {
        let args = LoginArgs {
            no_browser: true,
            label: None,
            email: None,
            capacity: Some(6.5),
            api_key_stdin: false,
            tags: vec!["work".into()],
        };
        let c = local_account_config(&args, "Acct A").unwrap();
        assert_eq!(c.id.as_str(), "acct-a");
        assert!(!c.allow_overage);
        assert!((c.capacity_weight - 6.5).abs() < f64::EPSILON);
        assert_eq!(c.tags, vec!["work".to_string()]);
        let bad = LoginArgs {
            capacity: Some(0.0),
            ..args
        };
        assert!(local_account_config(&bad, "x").is_err());
    }

    #[test]
    fn parses_all_eight_providers_and_validates_base_url() {
        for (raw, expected) in [
            ("anthropic", ProviderKind::Anthropic),
            ("claude", ProviderKind::Anthropic),
            ("openai", ProviderKind::OpenAi),
            ("codex", ProviderKind::OpenAi),
            ("gemini", ProviderKind::Gemini),
            ("google", ProviderKind::Gemini),
            ("xai", ProviderKind::Xai),
            ("grok", ProviderKind::Xai),
            ("openrouter", ProviderKind::OpenRouter),
            ("vercel", ProviderKind::Vercel),
            ("typesafe", ProviderKind::Typesafe),
            ("jev", ProviderKind::Typesafe),
            ("openai-compat", ProviderKind::OpenAiCompat),
            ("openai_compat", ProviderKind::OpenAiCompat),
            ("custom", ProviderKind::OpenAiCompat),
        ] {
            assert_eq!(parse_provider_arg(raw).unwrap(), expected, "{raw}");
        }
        assert!(parse_provider_arg("bogus").is_err());

        assert_eq!(validate_base_url_arg(None).unwrap(), None);
        assert_eq!(
            validate_base_url_arg(Some(" http://127.0.0.1:11434/ ".into())).unwrap(),
            Some("http://127.0.0.1:11434".into())
        );
        assert!(validate_base_url_arg(Some("ftp://example.test".into())).is_err());
        assert!(validate_base_url_arg(Some("https://user:pass@example.test".into())).is_err());
    }
}

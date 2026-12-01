//! Day-2 commands: `status`, `route`, `keys`, `login`, `peer status|failback`.

use crate::client::{Api, healthz, local_hub, open_existing_store, open_store, segment};
use crate::util::{
    Result, err, load_config, local_url, parse_duration, prompt_secret_line, read_stdin_secret,
    sanitize_id, stdout_is_terminal, take_secret_field, wipe_json,
};
use serde_json::{Value, json};
use std::path::Path;
use switchgear_core::{
    AccountConfig, AccountCredentials, AccountId, ClusterRole, ProviderKind, SecretString,
    SwitchgearConfig,
};
use switchgear_providers::AnthropicProvider;
use switchgear_providers::anthropic_oauth::PkceChallenge;
use switchgear_store::FileStore;

fn print_json(value: &Value) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn pct(v: &Value) -> String {
    v.as_f64()
        .map_or_else(|| "—".to_string(), |u| format!("{:.0}%", u * 100.0))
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
    println!(
        "{} {} ({})  policy {}  gen:seq {}:{}  accounts {}/{} active  affinity {}",
        api.base(),
        status["node_id"].as_str().unwrap_or("?"),
        status["role"].as_str().unwrap_or("?"),
        status["policy"].as_str().unwrap_or("?"),
        status["generation"],
        status["seq"],
        status["accounts_active"],
        status["accounts_total"],
        status["affinity_count"],
    );
    println!(
        "{:<20} {:>6} {:>8} {:>8} {:<10} NOTE",
        "ACCOUNT", "CAP", "5H", "7D", "STATE"
    );
    for a in accounts["accounts"].as_array().into_iter().flatten() {
        let c = &a["config"];
        let q = &a["quota"];
        let state = if c["enabled"] == false {
            "disabled".to_string()
        } else if a["health"]["cooldown_until"].is_string() {
            "cooldown".to_string()
        } else {
            "ready".to_string()
        };
        let note = match &a["override"] {
            Value::Object(o) => format!(
                "{} until {}",
                o.get("kind").and_then(Value::as_str).unwrap_or("?"),
                o.get("expires_at").and_then(Value::as_str).unwrap_or("?")
            ),
            _ => a["health"]["cooldown_reason"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
        };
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

// ----- route ----------------------------------------------------------------------------

pub async fn route_explain(
    config_path: &Path,
    model: &str,
    provider: &str,
    json_out: bool,
) -> Result<()> {
    let config = load_config(config_path)?;
    let api = Api::new(&config, None)?;
    let path = format!(
        "/route/explain?provider={}&model={}",
        segment(provider),
        segment(model)
    );
    let ex = api.get(&path).await?;
    if json_out {
        return print_json(&ex);
    }
    println!(
        "{} → {}  ({})",
        model,
        ex["selected"].as_str().unwrap_or("no eligible account"),
        ex["policy"].as_str().unwrap_or("?")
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

pub async fn keys_mint(config_path: &Path, name: &str) -> Result<()> {
    let config = load_config(config_path)?;
    let key = match hub_api(&config).await? {
        Some(api) => {
            let mut r = api.post("/keys", &json!({ "name": name })).await?;
            take_secret_field(&mut r, "key").unwrap_or_else(|| SecretString::new(""))
        }
        None => {
            refuse_key_edit_on_standby(&config)?;
            open_store(&config)?.mint_client_key(name)?
        }
    };
    if key.is_empty() {
        return err("the hub did not return a key");
    }
    if stdout_is_terminal() {
        eprintln!("client key {name:?} (shown once; store it in your client's config):");
    }
    println!("{}", key.expose_secret());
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

/// Names of client keys. Never values.
pub fn key_names_from_store(store: &FileStore) -> Vec<String> {
    store.key_ring().client_keys.keys().cloned().collect()
}

pub async fn keys_list(config_path: &Path, json_out: bool) -> Result<()> {
    let config = load_config(config_path)?;
    let names: Vec<String> = match hub_api(&config).await? {
        Some(api) => api.get("/keys").await?["keys"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        None => key_names_from_store(&open_existing_store(&config)?),
    };
    if json_out {
        return print_json(&json!({ "keys": names }));
    }
    if names.is_empty() {
        eprintln!("no client keys; mint one with `switchgear keys mint <name>`");
    }
    for n in names {
        println!("{n}");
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
    })
}

fn save_local(store: &FileStore, config: AccountConfig, creds: AccountCredentials) -> Result<()> {
    let id = config.id.clone();
    let config = match store.get_account(&id) {
        Some(existing) => AccountConfig {
            enabled: existing.config.enabled,
            allow_overage: existing.config.allow_overage,
            has_session_limit: existing.config.has_session_limit,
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
            let sent = api.post("/login/claude/finish", &body).await;
            wipe_json(&mut body);
            sent?;
        }
        None => {
            let provider = AnthropicProvider::new(Default::default())?;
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
    println!(
        "{} ({})  gen:seq {}:{}",
        local["id"].as_str().unwrap_or("?"),
        local["role"].as_str().unwrap_or("?"),
        local["generation"],
        local["seq"]
    );
    let list = peers["peers"].as_array().cloned().unwrap_or_default();
    if list.is_empty() {
        println!("  no peers configured (standalone)");
    }
    for p in list {
        println!(
            "  {:<16} {:<8} {:<11} gen:seq {}:{}  lag {}  {}",
            p["id"].as_str().unwrap_or("?"),
            p["role"].as_str().unwrap_or("?"),
            if p["reachable"] == true {
                "reachable"
            } else {
                "UNREACHABLE"
            },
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_list_names_never_values() {
        let dir = std::env::temp_dir().join(format!("sg-cli-keys-{}", std::process::id()));
        let store = FileStore::open_or_init(&dir, "node-k").unwrap();
        let a = store.mint_client_key("laptop").unwrap();
        let b = store.mint_client_key("desktop").unwrap();
        let names = key_names_from_store(&store);
        assert_eq!(names, vec!["desktop".to_string(), "laptop".to_string()]);
        let rendered = serde_json::to_string(&json!({ "keys": names })).unwrap();
        assert!(!rendered.contains(a.expose_secret()));
        assert!(!rendered.contains(b.expose_secret()));
        assert!(!rendered.contains("sgk_"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn login_account_defaults_guard_overage() {
        let args = LoginArgs {
            no_browser: true,
            label: None,
            email: None,
            capacity: Some(6.5),
            api_key_stdin: false,
        };
        let c = local_account_config(&args, "Acct A").unwrap();
        assert_eq!(c.id.as_str(), "acct-a");
        assert!(!c.allow_overage);
        assert!((c.capacity_weight - 6.5).abs() < f64::EPSILON);
        let bad = LoginArgs {
            capacity: Some(0.0),
            ..args
        };
        assert!(local_account_config(&bad, "x").is_err());
    }
}

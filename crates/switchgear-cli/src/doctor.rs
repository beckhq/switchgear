//! `switchgear doctor`: preflight checks. Reads only; never prints secrets.

use crate::client::{Api, healthz, local_hub, open_existing_store};
use crate::daemon::EDGE_KEY_FILE;
use crate::service::{ServiceRole, survives_reboot};
use crate::util::{Result, load_config, local_url, state_dir};
use serde::Serialize;
use serde_json::{Value, json};
use std::path::Path;
use switchgear_core::{AccountCredentials, ClusterRole, ProviderKind, SwitchgearConfig};
use switchgear_providers::{AnthropicConfig, OpenAiConfig};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug, Serialize)]
pub struct Check {
    pub name: &'static str,
    pub status: Level,
    pub detail: String,
}

fn check(name: &'static str, status: Level, detail: impl Into<String>) -> Check {
    Check {
        name,
        status,
        detail: detail.into(),
    }
}

#[cfg(unix)]
fn mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .ok()
        .map(|m| m.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
fn mode(_path: &Path) -> Option<u32> {
    None
}

/// Directory must be `0700`, every regular file in it `0600` (no group/other bits).
pub fn permission_checks(dir: &Path) -> Vec<Check> {
    let mut out = Vec::new();
    if !dir.exists() {
        out.push(check(
            "state_dir",
            Level::Fail,
            format!("{} does not exist; run `switchgear init`", dir.display()),
        ));
        return out;
    }
    match mode(dir) {
        Some(m) if m & 0o077 != 0 => out.push(check(
            "state_dir",
            Level::Fail,
            format!(
                "{} is mode {m:o}; run `chmod 700 {}`",
                dir.display(),
                dir.display()
            ),
        )),
        _ => out.push(check(
            "state_dir",
            Level::Ok,
            format!("{} (0700)", dir.display()),
        )),
    }
    let mut loose = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file()
                && let Some(m) = mode(&path)
                && m & 0o077 != 0
            {
                loose.push(format!(
                    "{} ({m:o})",
                    path.file_name().unwrap_or_default().to_string_lossy()
                ));
            }
        }
    }
    if loose.is_empty() {
        out.push(check("state_files", Level::Ok, "all files 0600"));
    } else {
        out.push(check(
            "state_files",
            Level::Fail,
            format!("too open: {}; run `chmod 600` on them", loose.join(", ")),
        ));
    }
    out
}

fn which(bin: &str) -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(bin))
        .find(|p| p.is_file())
}

fn tailscale_check() -> Check {
    let Some(bin) = which("tailscale") else {
        return check(
            "tailscale",
            Level::Ok,
            "not installed (only needed for multi-machine setups)",
        );
    };
    let out = std::process::Command::new(bin)
        .args(["status", "--json"])
        .output();
    let Ok(out) = out else {
        return check(
            "tailscale",
            Level::Warn,
            "installed but `tailscale status` failed",
        );
    };
    let status: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    match status["BackendState"].as_str() {
        Some("Running") => {
            let peers = status["Peer"].as_object().map_or(0, |p| p.len());
            check(
                "tailscale",
                Level::Ok,
                format!("running, {peers} peers (use `tailscale serve`, never `funnel`)"),
            )
        }
        Some(state) => check("tailscale", Level::Warn, format!("backend state {state}")),
        None => check("tailscale", Level::Warn, "status unavailable"),
    }
}

fn account_checks(config: &SwitchgearConfig, out: &mut Vec<Check>) {
    let store = match open_existing_store(config) {
        Ok(s) => s,
        Err(e) => {
            out.push(check("store", Level::Fail, e.to_string()));
            return;
        }
    };
    let accounts = store.list_accounts();
    let enabled = accounts.iter().filter(|a| a.config.enabled).count();
    let missing: Vec<String> = accounts
        .iter()
        .filter(|a| store.get_credentials(&a.config.id).is_none())
        .map(|a| a.config.id.to_string())
        .collect();
    let level = if accounts.is_empty() || !missing.is_empty() {
        Level::Warn
    } else {
        Level::Ok
    };
    let mut detail = format!("{} accounts, {enabled} enabled", accounts.len());
    if accounts.is_empty() {
        detail.push_str(if config.cluster.role == ClusterRole::Standby {
            "; waiting for replication from the primary"
        } else {
            "; add one with `switchgear login claude`"
        });
    }
    if !missing.is_empty() {
        detail.push_str(&format!("; no credentials: {}", missing.join(", ")));
    }
    out.push(check("accounts", level, detail));

    let threshold = config.routing.overage_guard_threshold;
    let overage: Vec<String> = accounts
        .iter()
        .filter(|a| a.config.allow_overage)
        .map(|a| a.config.id.to_string())
        .collect();
    if threshold > 0.98 || !overage.is_empty() {
        let mut detail = format!("threshold {:.0}%", threshold * 100.0);
        if !overage.is_empty() {
            detail.push_str(&format!(
                "; paid overage allowed on: {}",
                overage.join(", ")
            ));
        }
        out.push(check("overage_guard", Level::Warn, detail));
    } else {
        out.push(check(
            "overage_guard",
            Level::Ok,
            format!(
                "on at {:.0}%; no account may spill into paid overage",
                threshold * 100.0
            ),
        ));
    }
    let ring = store.key_ring();
    if matches!(
        config.cluster.role,
        ClusterRole::Primary | ClusterRole::Standby
    ) && ring.cluster_psk.is_none()
    {
        out.push(check(
            "cluster_psk",
            Level::Fail,
            "cluster role set but no PSK stored",
        ));
    }
    if config.cluster.role == ClusterRole::Primary && ring.client_keys.is_empty() {
        out.push(check(
            "client_keys",
            Level::Warn,
            "no client keys; mint one per machine with `switchgear keys mint <name>`",
        ));
    }

    let has_anthropic_cid = !AnthropicConfig::from_provider_config(&config.providers.anthropic)
        .client_id
        .trim()
        .is_empty();
    let has_openai_cid = !OpenAiConfig::from_provider_config(&config.providers.openai)
        .oauth_client_id
        .trim()
        .is_empty();
    let mut missing_oauth_cfg = Vec::new();
    for (provider, has_cid, key_name) in [
        (
            ProviderKind::Anthropic,
            has_anthropic_cid,
            "providers.anthropic.oauth_client_id",
        ),
        (
            ProviderKind::OpenAi,
            has_openai_cid,
            "providers.openai.oauth_client_id",
        ),
    ] {
        if has_cid {
            continue;
        }
        let oauth_ids: Vec<String> = accounts
            .iter()
            .filter(|a| {
                a.config.enabled
                    && a.config.provider == provider
                    && matches!(
                        store.get_credentials(&a.config.id),
                        Some(AccountCredentials::OAuth(_))
                    )
            })
            .map(|a| a.config.id.to_string())
            .collect();
        if !oauth_ids.is_empty() {
            missing_oauth_cfg.push(format!(
                "missing `{key_name}` for OAuth account(s): {}",
                oauth_ids.join(", ")
            ));
        }
    }
    if missing_oauth_cfg.is_empty() {
        out.push(check(
            "oauth_refresh",
            Level::Ok,
            "all OAuth accounts have provider client_id configured locally",
        ));
    } else {
        out.push(check(
            "oauth_refresh",
            Level::Fail,
            missing_oauth_cfg.join("; "),
        ));
    }
}

async fn live_account_checks(config: &SwitchgearConfig, out: &mut Vec<Check>) {
    let api = match Api::new(config, None) {
        Ok(a) => a,
        Err(e) => {
            out.push(check("store", Level::Fail, e.to_string()));
            return;
        }
    };
    let accounts_val = match api.get("/accounts").await {
        Ok(v) => v,
        Err(e) => {
            out.push(check("accounts", Level::Fail, e.to_string()));
            return;
        }
    };
    let accounts = accounts_val["accounts"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let enabled = accounts
        .iter()
        .filter(|a| a["config"]["enabled"] == true)
        .count();
    let level = if accounts.is_empty() {
        Level::Warn
    } else {
        Level::Ok
    };
    let mut detail = format!("{} accounts, {enabled} enabled", accounts.len());
    if accounts.is_empty() {
        detail.push_str(if config.cluster.role == ClusterRole::Standby {
            "; waiting for replication from the primary"
        } else {
            "; add one with `switchgear login claude`"
        });
    }
    out.push(check("accounts", level, detail));

    let threshold = config.routing.overage_guard_threshold;
    let overage: Vec<&str> = accounts
        .iter()
        .filter(|a| a["config"]["allow_overage"] == true)
        .filter_map(|a| a["config"]["id"].as_str())
        .collect();
    if threshold > 0.98 || !overage.is_empty() {
        let mut detail = format!("threshold {:.0}%", threshold * 100.0);
        if !overage.is_empty() {
            detail.push_str(&format!(
                "; paid overage allowed on: {}",
                overage.join(", ")
            ));
        }
        out.push(check("overage_guard", Level::Warn, detail));
    } else {
        out.push(check(
            "overage_guard",
            Level::Ok,
            format!(
                "on at {:.0}%; no account may spill into paid overage",
                threshold * 100.0
            ),
        ));
    }

    if let Ok(status_val) = api.get("/status").await {
        let warnings: Vec<String> = status_val["mirror_warnings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|w| w.as_str().map(str::to_string))
            .collect();
        if warnings.is_empty() {
            out.push(check(
                "mirror_parity",
                Level::Ok,
                "local hub and reachable peers have matching OAuth refresh capabilities",
            ));
        } else {
            out.push(check("mirror_parity", Level::Fail, warnings.join("; ")));
        }
    }
}

pub async fn run(config_path: &Path) -> Value {
    run_with(config_path, true).await
}

/// `probe_tailscale = false` skips running the `tailscale` binary (tests).
pub async fn run_with(config_path: &Path, probe_tailscale: bool) -> Value {
    let mut checks = Vec::new();
    let config = match load_config(config_path) {
        Ok(c) => {
            checks.push(check(
                "config",
                Level::Ok,
                format!("{}", config_path.display()),
            ));
            Some(c)
        }
        Err(e) => {
            checks.push(check("config", Level::Fail, e.to_string()));
            None
        }
    };
    if let Some(config) = &config {
        match state_dir(config) {
            Ok(dir) => {
                checks.extend(permission_checks(&dir));
                if config.cluster.role == ClusterRole::Edge {
                    let has_key = dir.join(EDGE_KEY_FILE).exists();
                    checks.push(check(
                        "edge_key",
                        if has_key { Level::Ok } else { Level::Warn },
                        if has_key {
                            "stored".to_string()
                        } else {
                            "missing; pipe one in with `switchgear edge set-key --stdin`".into()
                        },
                    ));
                } else if dir.exists() {
                    if local_hub(config).await.is_some() {
                        live_account_checks(config, &mut checks).await;
                    } else {
                        account_checks(config, &mut checks);
                    }
                }
            }
            Err(e) => checks.push(check("state_dir", Level::Fail, e.to_string())),
        }
        let base = local_url(config);
        match healthz(&base).await {
            Some(h) => checks.push(check(
                "daemon",
                Level::Ok,
                format!(
                    "{} {} running at {base} (version {})",
                    h["role"].as_str().unwrap_or("?"),
                    h["node_id"].as_str().unwrap_or("?"),
                    h["version"].as_str().unwrap_or("?")
                ),
            )),
            None => checks.push(check(
                "daemon",
                Level::Warn,
                format!(
                    "nothing answers at {base}; start it with `switchgear service install --role {}`",
                    if config.cluster.role == ClusterRole::Edge {
                        "edge"
                    } else {
                        "hub"
                    }
                ),
            )),
        }
        let role = if config.cluster.role == ClusterRole::Edge {
            ServiceRole::Edge
        } else {
            ServiceRole::Hub
        };
        if let Ok(Some((ok, detail))) = survives_reboot(role) {
            checks.push(check(
                "service",
                if ok { Level::Ok } else { Level::Warn },
                detail,
            ));
        }
        if config.cluster.role == ClusterRole::Edge {
            for hub in &config.edge.hubs {
                let ok = healthz(hub).await.is_some();
                checks.push(check(
                    "hub",
                    if ok { Level::Ok } else { Level::Warn },
                    format!("{hub} {}", if ok { "reachable" } else { "unreachable" }),
                ));
            }
        }
        if !matches!(
            config.server.host.as_str(),
            "127.0.0.1" | "::1" | "localhost"
        ) {
            checks.push(check(
                "bind",
                Level::Warn,
                format!(
                    "listening on {}; prefer 127.0.0.1 plus `tailscale serve` for private access",
                    config.server.host
                ),
            ));
        }
    }
    if probe_tailscale {
        checks.push(tailscale_check());
    }
    let ok = !checks.iter().any(|c| c.status == Level::Fail);
    json!({
        "ok": ok,
        "version": env!("CARGO_PKG_VERSION"),
        "config_path": config_path.display().to_string(),
        "role": config.as_ref().map(|c| c.cluster.role),
        "node_id": config.as_ref().map(|c| c.cluster.node_id.clone()),
        "checks": checks,
    })
}

pub async fn doctor(config_path: &Path, json_out: bool) -> Result<bool> {
    let report = run(config_path).await;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "switchgear {} doctor ({})",
            env!("CARGO_PKG_VERSION"),
            report["config_path"].as_str().unwrap_or_default()
        );
        for c in report["checks"].as_array().into_iter().flatten() {
            let tag = match c["status"].as_str() {
                Some("ok") => " ok ",
                Some("warn") => "warn",
                _ => "FAIL",
            };
            println!(
                "[{tag}] {:<14} {}",
                c["name"].as_str().unwrap_or("?"),
                c["detail"].as_str().unwrap_or_default()
            );
        }
    }
    Ok(report["ok"] == true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn flags_loose_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("sg-cli-doctor-{}", std::process::id()));
        switchgear_store::ensure_private_dir(&dir).unwrap();
        switchgear_store::atomic_write(&dir.join("a.json"), b"{}").unwrap();
        let checks = permission_checks(&dir);
        assert!(checks.iter().all(|c| c.status == Level::Ok), "{checks:?}");

        std::fs::set_permissions(dir.join("a.json"), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let checks = permission_checks(&dir);
        assert_eq!(checks.iter().filter(|c| c.status == Level::Fail).count(), 2);
        std::fs::remove_dir_all(&dir).unwrap();

        let missing = permission_checks(&dir);
        assert_eq!(missing[0].status, Level::Fail);
    }

    #[tokio::test]
    async fn doctor_reports_missing_config_as_failure() {
        let path = std::env::temp_dir().join(format!("sg-cli-none-{}/c.toml", std::process::id()));
        let report = run_with(&path, false).await;
        assert_eq!(report["ok"], false);
        assert_eq!(report["checks"][0]["name"], "config");
        assert_eq!(report["checks"][0]["status"], "fail");
    }
}

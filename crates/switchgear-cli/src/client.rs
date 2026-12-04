//! Talking to a running hub: health probe and the management API.

use crate::util::{CliError, Result, err, local_url, state_dir};
use reqwest::Method;
use serde_json::Value;
use std::time::Duration;
use switchgear_core::{SecretString, SwitchgearConfig};
use switchgear_store::FileStore;

/// Environment variable that supplies a management key (e.g. for `--url` to another hub).
pub const MANAGEMENT_KEY_ENV: &str = "SWITCHGEAR_MANAGEMENT_KEY";

fn http(base: &str, timeout: Duration) -> Result<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(3))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("switchgear-cli/", env!("CARGO_PKG_VERSION")));
    if base.contains("://127.0.0.1") || base.contains("://localhost") || base.contains("://[::1]") {
        b = b.no_proxy();
    }
    Ok(b.build()?)
}

/// `GET <base>/healthz`, or `None` if nothing answers.
pub async fn healthz(base: &str) -> Option<Value> {
    let client = http(base, Duration::from_millis(1500)).ok()?;
    let resp = client.get(format!("{base}/healthz")).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json().await.ok()
}

/// The local daemon's health if it is a hub (not an edge).
pub async fn local_hub(config: &SwitchgearConfig) -> Option<Value> {
    healthz(&local_url(config))
        .await
        .filter(|h| h["role"] != "edge")
}

/// Opens the local store (creating nothing new beyond what `open_or_init` ensures).
pub fn open_store(config: &SwitchgearConfig) -> Result<FileStore> {
    let dir = state_dir(config)?;
    Ok(FileStore::open_or_init(&dir, &config.cluster.node_id)?)
}

/// Opens the local store only if its directory already exists.
pub fn open_existing_store(config: &SwitchgearConfig) -> Result<FileStore> {
    let dir = state_dir(config)?;
    if !dir.exists() {
        return err(format!(
            "no state directory at {}; run `switchgear init --role hub` first",
            dir.display()
        ));
    }
    open_store(config)
}

pub struct Api {
    base: String,
    key: SecretString,
    http: reqwest::Client,
}

impl Api {
    /// Management API client for `url` (default: the local daemon). The key comes from
    /// `$SWITCHGEAR_MANAGEMENT_KEY`, else from the local state directory.
    pub fn new(config: &SwitchgearConfig, url: Option<&str>) -> Result<Self> {
        let base = url
            .map(|u| u.trim_end_matches('/').to_string())
            .unwrap_or_else(|| local_url(config));
        let from_env = std::env::var(MANAGEMENT_KEY_ENV)
            .ok()
            .map(SecretString::new);
        let key = match from_env {
            Some(k) if !k.expose_secret().trim().is_empty() => {
                SecretString::new(k.expose_secret().trim())
            }
            _ => {
                let dir = state_dir(config)?;
                if !dir.exists() {
                    return err(format!(
                        "no state directory at {}; run `switchgear init --role hub` first",
                        dir.display()
                    ));
                }
                FileStore::read_management_key(&dir)?
            }
        };
        Ok(Self {
            http: http(&base, Duration::from_secs(60))?,
            base,
            key,
        })
    }

    #[cfg(test)]
    pub fn with_key(base: &str, key: SecretString) -> Result<Self> {
        let base = base.trim_end_matches('/').to_string();
        Ok(Self {
            http: http(&base, Duration::from_secs(60))?,
            base,
            key,
        })
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    pub async fn call(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Value> {
        let mut req = self
            .http
            .request(method, format!("{}/api/v1{path}", self.base))
            .bearer_auth(self.key.expose_secret());
        if let Some(body) = body {
            req = req.json(body);
        }
        let resp = req.send().await.map_err(|e| {
            CliError(format!(
                "cannot reach the hub at {} ({}); is it running? (`switchgear service status`)",
                self.base,
                e.without_url()
            ))
        })?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        let json: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        if status == reqwest::StatusCode::UNAUTHORIZED {
            return err(format!(
                "the hub at {} rejected the management key (set ${MANAGEMENT_KEY_ENV} for a remote hub)",
                self.base
            ));
        }
        if !status.is_success() {
            let msg = json["message"]
                .as_str()
                .or_else(|| json["error"].as_str())
                .unwrap_or("request failed");
            return err(format!("hub answered {status}: {msg}"));
        }
        Ok(json)
    }

    pub async fn get(&self, path: &str) -> Result<Value> {
        self.call(Method::GET, path, None).await
    }

    pub async fn post(&self, path: &str, body: &Value) -> Result<Value> {
        self.call(Method::POST, path, Some(body)).await
    }

    pub async fn put(&self, path: &str, body: &Value) -> Result<Value> {
        self.call(Method::PUT, path, Some(body)).await
    }

    pub async fn patch(&self, path: &str, body: &Value) -> Result<Value> {
        self.call(Method::PATCH, path, Some(body)).await
    }

    pub async fn delete(&self, path: &str) -> Result<Value> {
        self.call(Method::DELETE, path, None).await
    }
}

/// Percent-encodes one path segment.
pub fn segment(raw: &str) -> String {
    let mut out = String::new();
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn segments_are_encoded() {
        assert_eq!(super::segment("acct-a"), "acct-a");
        assert_eq!(super::segment("a b/c"), "a%20b%2Fc");
    }
}

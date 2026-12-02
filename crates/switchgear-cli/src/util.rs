//! Paths, config I/O, errors, durations and small helpers shared by every command.

use std::fmt;
use std::io::{self, BufRead, IsTerminal, Read};
use std::path::{Path, PathBuf};
use switchgear_core::{SecretString, SwitchgearConfig};
use switchgear_store::{atomic_write, ensure_private_dir};

/// CLI error: a message for the user. Never built from secret material.
#[derive(Debug)]
pub struct CliError(pub String);

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CliError {}

pub type Result<T> = std::result::Result<T, CliError>;

macro_rules! from_error {
    ($($ty:ty),* $(,)?) => {$(
        impl From<$ty> for CliError {
            fn from(e: $ty) -> Self {
                CliError(e.to_string())
            }
        }
    )*};
}
from_error!(
    io::Error,
    toml::de::Error,
    toml::ser::Error,
    serde_json::Error,
    switchgear_store::StoreError,
    switchgear_cluster::ClusterError,
    switchgear_server::ServerError,
    switchgear_core::ProviderError,
);

impl From<reqwest::Error> for CliError {
    fn from(e: reqwest::Error) -> Self {
        // Without the URL: it may contain a query the user did not mean to echo.
        CliError(e.without_url().to_string())
    }
}

pub fn err<T>(msg: impl Into<String>) -> Result<T> {
    Err(CliError(msg.into()))
}

pub fn home() -> Result<PathBuf> {
    dirs::home_dir().ok_or_else(|| CliError("cannot find the home directory".into()))
}

/// `$SWITCHGEAR_CONFIG` is handled by clap; this is the fallback.
pub fn default_config_path() -> Result<PathBuf> {
    Ok(home()?.join(".config/switchgear/config.toml"))
}

pub fn default_state_dir() -> Result<PathBuf> {
    Ok(home()?.join(".local/share/switchgear"))
}

/// Expands a leading `~/`.
pub fn expand(path: &Path) -> Result<PathBuf> {
    match path.strip_prefix("~") {
        Ok(rest) => Ok(home()?.join(rest)),
        Err(_) => Ok(path.to_path_buf()),
    }
}

pub fn config_path(arg: Option<&Path>) -> Result<PathBuf> {
    match arg {
        Some(p) => expand(p),
        None => default_config_path(),
    }
}

pub fn load_config(path: &Path) -> Result<SwitchgearConfig> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        CliError(format!(
            "cannot read {} ({e}); run `switchgear init` first",
            path.display()
        ))
    })?;
    toml::from_str(&raw).map_err(|e| CliError(format!("invalid {}: {e}", path.display())))
}

pub fn load_config_or_default(path: &Path) -> Result<SwitchgearConfig> {
    if path.exists() {
        load_config(path)
    } else {
        Ok(SwitchgearConfig::default())
    }
}

/// Writes the config atomically, `0600` inside a `0700` directory.
pub fn save_config(path: &Path, config: &SwitchgearConfig) -> Result<()> {
    if let Some(dir) = path.parent() {
        ensure_private_dir(dir)?;
    }
    let body = format!(
        "# switchgear configuration (non-secret: keys and tokens live in the state directory)\n{}",
        toml::to_string_pretty(config)?
    );
    atomic_write(path, body.as_bytes())?;
    Ok(())
}

pub fn state_dir(config: &SwitchgearConfig) -> Result<PathBuf> {
    match &config.server.state_dir {
        Some(dir) => expand(dir),
        None => default_state_dir(),
    }
}

/// Base URL of the local daemon from config (`0.0.0.0`/`::` map to loopback).
pub fn local_url(config: &SwitchgearConfig) -> String {
    let host = match config.server.host.as_str() {
        "0.0.0.0" | "" => "127.0.0.1".to_string(),
        "::" => "[::1]".to_string(),
        h if h.contains(':') && !h.starts_with('[') => format!("[{h}]"),
        h => h.to_string(),
    };
    format!("http://{host}:{}", config.server.port)
}

/// Longest secret accepted on stdin.
const MAX_SECRET_LEN: usize = 4096;

/// Reads all of stdin as one trimmed secret token.
pub fn read_stdin_secret(what: &str) -> Result<SecretString> {
    read_secret_from(&mut io::stdin().lock(), what)
}

/// [`read_stdin_secret`] over any reader. The raw buffer is wiped once the token is copied
/// out, and on every error path.
pub fn read_secret_from(reader: &mut impl Read, what: &str) -> Result<SecretString> {
    // Pre-sized so the buffer is not reallocated (leaving unwiped copies) for any secret
    // short enough to be accepted.
    let mut buf = String::with_capacity(MAX_SECRET_LEN * 2 + 64);
    let read = reader
        .take(u64::try_from(MAX_SECRET_LEN * 2).unwrap_or(u64::MAX))
        .read_to_string(&mut buf);
    let raw = SecretString::new(buf);
    read?;
    secret_token(raw.expose_secret(), what, "on stdin")
}

/// Prompts on stderr and reads one secret line (e.g. an OAuth code) from stdin.
pub fn prompt_secret_line(prompt: &str, what: &str) -> Result<SecretString> {
    eprint!("{prompt}");
    let mut buf = String::with_capacity(MAX_SECRET_LEN * 2 + 64);
    let read = io::stdin().lock().read_line(&mut buf);
    let raw = SecretString::new(buf);
    read?;
    secret_token(raw.expose_secret(), what, "entered")
}

fn secret_token(raw: &str, what: &str, source: &str) -> Result<SecretString> {
    let value = raw.trim();
    if value.is_empty() {
        return err(format!("no {what} {source}"));
    }
    if value.chars().any(char::is_whitespace) || value.len() > MAX_SECRET_LEN {
        return err(format!("{what} {source} must be a single token"));
    }
    Ok(SecretString::new(value))
}

/// Wipes a string that held a secret (moving it into a `SecretString` zeroizes it on drop).
pub fn wipe(value: String) {
    drop(SecretString::new(value));
}

/// Wipes every string in a JSON request body after it was sent (e.g. one carrying an API
/// key or an OAuth code), so the copy `json!` made does not linger in freed memory.
pub fn wipe_json(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(s) => wipe(std::mem::take(s)),
        serde_json::Value::Array(items) => items.iter_mut().for_each(wipe_json),
        serde_json::Value::Object(map) => map.values_mut().for_each(wipe_json),
        _ => {}
    }
}

/// Moves `value[field]` out of a JSON response as a secret, without copying it.
pub fn take_secret_field(value: &mut serde_json::Value, field: &str) -> Option<SecretString> {
    match value.get_mut(field).map(serde_json::Value::take) {
        Some(serde_json::Value::String(s)) => Some(SecretString::new(s)),
        _ => None,
    }
}

pub fn stdin_is_terminal() -> bool {
    io::stdin().is_terminal()
}

pub fn stdout_is_terminal() -> bool {
    io::stdout().is_terminal()
}

/// Parses `6h`, `30m`, `1d`, `90s`, `2w`, or compounds like `1h30m`, into seconds.
pub fn parse_duration(raw: &str) -> Result<u64> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return err("empty duration");
    }
    let mut total: u64 = 0;
    let mut digits = String::new();
    for c in s.chars() {
        if c.is_ascii_digit() {
            digits.push(c);
            continue;
        }
        let unit = match c {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86_400,
            'w' => 604_800,
            _ => return err(format!("invalid duration {raw:?}: unknown unit {c:?}")),
        };
        if digits.is_empty() {
            return err(format!("invalid duration {raw:?}: unit without a number"));
        }
        let n: u64 = digits
            .parse()
            .map_err(|_| CliError(format!("invalid duration {raw:?}")))?;
        total = n
            .checked_mul(unit)
            .and_then(|v| total.checked_add(v))
            .ok_or_else(|| CliError(format!("duration {raw:?} is too large")))?;
        digits.clear();
    }
    if !digits.is_empty() {
        return err(format!(
            "invalid duration {raw:?}: add a unit (s, m, h, d, w), e.g. 6h"
        ));
    }
    if total == 0 {
        return err("duration must be greater than zero");
    }
    Ok(total)
}

/// Short hostname of this machine, for a default node id.
pub fn short_hostname() -> String {
    let from_cmd = std::process::Command::new("hostname")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    let name = from_cmd
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_default();
    let short = name.split('.').next().unwrap_or_default();
    let cleaned = sanitize_id(short);
    if cleaned.is_empty() {
        "switchgear-node".into()
    } else {
        cleaned
    }
}

/// Lowercase letters, digits and `-` only.
pub fn sanitize_id(raw: &str) -> String {
    let mut out = String::new();
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_end_matches('-').to_string()
}

/// First DNS label of a URL's host (`https://hub-a.example.ts.net:8317` → `hub-a`).
pub fn host_label(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let host = rest.split(['/', ':']).next()?;
    let label = sanitize_id(host.split('.').next()?);
    (!label.is_empty()).then_some(label)
}

pub fn check_url(url: &str) -> Result<String> {
    let trimmed = url.trim().trim_end_matches('/');
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
        return err(format!("{url:?} must start with http:// or https://"));
    }
    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("6h").unwrap(), 21_600);
        assert_eq!(parse_duration("30m").unwrap(), 1_800);
        assert_eq!(parse_duration("1d").unwrap(), 86_400);
        assert_eq!(parse_duration("90s").unwrap(), 90);
        assert_eq!(parse_duration("2w").unwrap(), 1_209_600);
        assert_eq!(parse_duration("1h30m").unwrap(), 5_400);
        assert_eq!(parse_duration(" 12H ").unwrap(), 43_200);
        for bad in [
            "",
            "6",
            "h",
            "0h",
            "6x",
            "-1h",
            "1.5h",
            "99999999999999999999d",
        ] {
            assert!(parse_duration(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn ids_and_urls() {
        assert_eq!(sanitize_id("My_Mac.local"), "my-mac-local");
        assert_eq!(
            host_label("https://hub-a.example.ts.net:8317").as_deref(),
            Some("hub-a")
        );
        assert_eq!(host_label("http://10.0.0.5:8317").as_deref(), Some("10"));
        assert!(check_url("hub:8317").is_err());
        assert_eq!(check_url("https://h/").unwrap(), "https://h");
    }

    #[test]
    fn stdin_secrets_are_secret_strings_and_validated() {
        let s = read_secret_from(&mut "  sgk_abc123\n".as_bytes(), "client key").unwrap();
        assert_eq!(s.expose_secret(), "sgk_abc123");
        // Redacted when formatted: the reader hands back a SecretString, not a String.
        assert_eq!(format!("{s:?}"), "SecretString([REDACTED])");
        for (input, msg) in [
            ("", "no client key on stdin"),
            ("   \n", "no client key on stdin"),
            ("two tokens", "must be a single token"),
        ] {
            let e = read_secret_from(&mut input.as_bytes(), "client key").unwrap_err();
            assert!(e.0.contains(msg), "{input:?}: {e}");
            assert!(!e.0.contains("tokens"), "error must not echo input");
        }
        let long = "x".repeat(MAX_SECRET_LEN + 1);
        assert!(read_secret_from(&mut long.as_bytes(), "PSK").is_err());
    }

    #[test]
    fn json_bodies_are_wiped_and_secret_fields_moved_out() {
        let mut body = serde_json::json!({
            "api_key": "sk-test", "nested": { "code": "c0de" }, "list": ["a"], "n": 1
        });
        wipe_json(&mut body);
        assert_eq!(
            body,
            serde_json::json!({"api_key": "", "nested": {"code": ""}, "list": [""], "n": 1})
        );
        let mut resp = serde_json::json!({ "name": "ci", "key": "sgk_value" });
        let key = take_secret_field(&mut resp, "key").unwrap();
        assert_eq!(key.expose_secret(), "sgk_value");
        assert_eq!(resp["key"], serde_json::Value::Null);
        assert!(take_secret_field(&mut resp, "missing").is_none());
    }

    #[test]
    fn local_url_maps_wildcards() {
        let mut c = SwitchgearConfig::default();
        assert_eq!(local_url(&c), "http://127.0.0.1:8317");
        c.server.host = "0.0.0.0".into();
        c.server.port = 9000;
        assert_eq!(local_url(&c), "http://127.0.0.1:9000");
        c.server.host = "::1".into();
        assert_eq!(local_url(&c), "http://[::1]:9000");
    }

    #[test]
    fn config_round_trips_with_private_modes() {
        let dir = std::env::temp_dir().join(format!("sg-cli-cfg-{}", std::process::id()));
        let path = dir.join("nested/config.toml");
        let mut c = SwitchgearConfig::default();
        c.cluster.node_id = "node-x".into();
        save_config(&path, &c).unwrap();
        assert_eq!(load_config(&path).unwrap().cluster.node_id, "node-x");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

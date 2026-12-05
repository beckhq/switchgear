//! Passive client CLI, edge, and hub version parsing and fleet-relative drift evaluation.
//!
//! Strictly read-only and offline: compares versions observed across your own fleet without
//! making external network calls or running local subprocesses.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

/// Maximum accepted length for a sanitized version string.
const MAX_VERSION_LEN: usize = 48;

/// One prerelease identifier in a SemVer-style version string.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PreIdent {
    Numeric(u64),
    Alpha(String),
}

impl Ord for PreIdent {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            // SemVer 2.0.0 §11.4.3: numeric identifiers always have lower precedence than non-numeric.
            (Self::Numeric(_), Self::Alpha(_)) => Ordering::Less,
            (Self::Alpha(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::Alpha(a), Self::Alpha(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreIdent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Parsed SemVer-style version supporting `X.Y`, `X.Y.Z`, prereleases (e.g. `0.164.0-alpha.11.1`),
/// and ignored `+build` metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedVersion {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pre: Vec<PreIdent>,
    raw: String,
}

impl ParsedVersion {
    /// Parses and normalizes a version token (stripping an optional leading `v`/`V`).
    ///
    /// Rejects control characters, whitespace, overly long strings, or tokens without at least
    /// `major.minor` numeric segments so untrusted headers can never inject arbitrary text.
    pub fn parse(input: &str) -> Option<Self> {
        let trimmed = input.trim();
        let stripped = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);
        if stripped.is_empty() || stripped.len() > MAX_VERSION_LEN {
            return None;
        }
        if !stripped
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
        {
            return None;
        }

        // Ignore build metadata after `+` for comparison (SemVer §10).
        let (without_build, _build) = match stripped.split_once('+') {
            Some((left, right)) => {
                if right.is_empty() {
                    return None;
                }
                (left, Some(right))
            }
            None => (stripped, None),
        };

        let (core, pre_str) = match without_build.split_once('-') {
            Some((left, right)) => {
                if right.is_empty() {
                    return None;
                }
                (left, Some(right))
            }
            None => (without_build, None),
        };

        let parts: Vec<&str> = core.split('.').collect();
        if !(2..=3).contains(&parts.len()) {
            return None;
        }
        let major = parts[0].parse::<u64>().ok()?;
        let minor = parts[1].parse::<u64>().ok()?;
        let patch = if parts.len() == 3 {
            parts[2].parse::<u64>().ok()?
        } else {
            0
        };

        let mut pre = Vec::new();
        if let Some(pre_raw) = pre_str {
            for seg in pre_raw.split('.') {
                if seg.is_empty() {
                    return None;
                }
                if seg.bytes().all(|b| b.is_ascii_digit()) {
                    pre.push(PreIdent::Numeric(seg.parse::<u64>().ok()?));
                } else {
                    pre.push(PreIdent::Alpha(seg.to_ascii_lowercase()));
                }
            }
        }

        Some(Self {
            major,
            minor,
            patch,
            pre,
            raw: stripped.to_string(),
        })
    }

    /// Returns the sanitized, normalized version string (without any leading `v`).
    pub fn as_str(&self) -> &str {
        &self.raw
    }
}

impl Ord for ParsedVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                // SemVer §11.3: a normal release has higher precedence than a prerelease.
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            })
    }
}

impl PartialOrd for ParsedVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Compares two version strings using SemVer-style precedence.
pub fn compare_versions(a: &str, b: &str) -> Option<Ordering> {
    Some(ParsedVersion::parse(a)?.cmp(&ParsedVersion::parse(b)?))
}

/// Validates and normalizes a raw version header value (e.g. `X-Switchgear-Edge-Version`).
pub fn sanitize_version(raw: &str) -> Option<String> {
    ParsedVersion::parse(raw).map(|v| v.raw)
}

/// Known coding-agent CLI product prefixes mapped to a short normalized component name.
const KNOWN_CLI_PREFIXES: &[(&str, &str)] = &[
    ("claude-cli", "claude"),
    ("claude-code", "claude"),
    ("codex_cli_rs", "codex"),
    ("codex_exec", "codex"),
    ("codex_tui", "codex"),
    ("codex-cli", "codex"),
    ("codex", "codex"),
    ("gemini-cli", "gemini"),
    ("geminicli", "gemini"),
    ("opencode", "opencode"),
    ("aider", "aider"),
    ("cline", "cline"),
    ("roo-code", "roo"),
    ("t3-code", "t3-code"),
    ("t3code", "t3-code"),
    ("amp-cli", "amp"),
    ("goose-cli", "goose"),
    ("switchgear", "switchgear"),
];

/// Passively extracts `(component, version)` for a known coding-agent CLI from an incoming
/// request's `User-Agent` header and/or URL query string (such as Codex `?client_version=...`).
///
/// Generic HTTP libraries (`curl`, `reqwest`, `node`, `undici`, browsers) are intentionally
/// ignored so the fleet view stays focused on actual agent CLIs.
pub fn extract_client_cli(
    user_agent: Option<&str>,
    query: Option<&str>,
) -> Option<(String, String)> {
    if let Some(ua) = user_agent
        && let Some(found) = extract_cli_from_user_agent(ua)
    {
        return Some(found);
    }

    if let Some(q) = query
        && let Some(ver) =
            extract_query_param(q, "client_version").and_then(|raw| sanitize_version(&raw))
    {
        // `?client_version=` is sent by Codex CLI on Responses API calls.
        return Some(("codex".to_string(), ver));
    }

    None
}

fn extract_cli_from_user_agent(ua: &str) -> Option<(String, String)> {
    // Split on whitespace and strip surrounding punctuation like `(` or `)` or `;`.
    for raw_token in ua.split_whitespace() {
        let token = raw_token.trim_matches(|c: char| matches!(c, '(' | ')' | ';' | ','));
        let Some((product, ver_raw)) = token.split_once('/') else {
            continue;
        };
        let product_lower = product.trim().to_ascii_lowercase();
        if let Some((_, canonical)) = KNOWN_CLI_PREFIXES
            .iter()
            .find(|(prefix, _)| *prefix == product_lower)
            && let Some(ver) = sanitize_version(ver_raw)
        {
            return Some(((*canonical).to_string(), ver));
        }
    }
    None
}

fn extract_query_param(query: &str, key: &str) -> Option<String> {
    let q = query.strip_prefix('?').unwrap_or(query);
    for pair in q.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        if k == key {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// One passively observed component version on a client key (e.g. `edge`, `claude`, `codex`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedVersion {
    /// Normalized component identifier (e.g. `"edge"`, `"claude"`, `"codex"`).
    pub component: String,
    /// Sanitized version string (e.g. `"0.2.2"`, `"0.164.0-alpha.11.1"`).
    pub version: String,
    /// Most recent request timestamp that carried this version.
    pub last_seen: DateTime<Utc>,
}

/// Fleet-relative version status for one component on one client key or hub.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentVersionStatus {
    /// Normalized component identifier (e.g. `"edge"`, `"claude"`, `"codex"`).
    pub component: String,
    /// Version observed on this client key or node.
    pub version: String,
    /// Most recent observation timestamp.
    pub last_seen: DateTime<Utc>,
    /// Highest version observed anywhere in the fleet for this component (set when `behind` is true).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_in_fleet: Option<String>,
    /// Machine or hub name where `latest_in_fleet` was observed (set when `behind` is true).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_on: Option<String>,
    /// True when another machine or hub in the fleet is running a strictly newer version.
    pub behind: bool,
}

/// Fleet-wide summary for one component (`hub`, `edge`, `claude`, `codex`, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetComponentSummary {
    pub component: String,
    pub latest_version: String,
    pub latest_on: String,
    pub observed_count: usize,
    pub behind_count: usize,
}

/// Fleet-relative version drift summary across hubs, edges, and client CLIs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetVersionSummary {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub components: Vec<FleetComponentSummary>,
    #[serde(default)]
    pub behind_total: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_compares_semver_and_prereleases() {
        let alpha2 = ParsedVersion::parse("v0.164.0-alpha.2").unwrap();
        let alpha11 = ParsedVersion::parse("0.164.0-alpha.11.1").unwrap();
        let beta1 = ParsedVersion::parse("0.164.0-beta.1").unwrap();
        let release = ParsedVersion::parse("0.164.0").unwrap();
        let newer = ParsedVersion::parse("0.174.0").unwrap();

        assert_eq!(alpha2.as_str(), "0.164.0-alpha.2");
        assert!(alpha2 < alpha11);
        assert!(alpha11 < beta1);
        assert!(beta1 < release);
        assert!(release < newer);

        // Two-part versions default patch to 0; build metadata does not affect precedence.
        let short = ParsedVersion::parse("2.1").unwrap();
        let full = ParsedVersion::parse("2.1.0+build.42").unwrap();
        assert_eq!(short.cmp(&full), Ordering::Equal);

        // Invalid or suspicious strings are rejected.
        assert!(ParsedVersion::parse("").is_none());
        assert!(ParsedVersion::parse("1").is_none());
        assert!(ParsedVersion::parse("0.2.1<script>").is_none());
        assert!(ParsedVersion::parse("0.2.1; rm -rf /").is_none());
        assert!(ParsedVersion::parse("0.2.").is_none());
    }

    #[test]
    fn extracts_known_agent_clis_and_ignores_generic_http_clients() {
        assert_eq!(
            extract_client_cli(Some("claude-cli/2.1.12 (external, cli)"), None),
            Some(("claude".into(), "2.1.12".into()))
        );
        assert_eq!(
            extract_client_cli(
                Some("codex_cli_rs/0.164.0-alpha.11.1 (Mac OS 15.6.0; arm64) xterm-256color"),
                Some("client_version=0.164.0-alpha.11.1")
            ),
            Some(("codex".into(), "0.164.0-alpha.11.1".into()))
        );
        assert_eq!(
            extract_client_cli(Some("GeminiCLI/0.8.4 (darwin; arm64)"), None),
            Some(("gemini".into(), "0.8.4".into()))
        );
        assert_eq!(
            extract_client_cli(Some("opencode/0.3.2"), None),
            Some(("opencode".into(), "0.3.2".into()))
        );
        assert_eq!(
            extract_client_cli(None, Some("debug&client_version=0.174.0")),
            Some(("codex".into(), "0.174.0".into()))
        );
        assert_eq!(
            extract_client_cli(None, Some("foo=bar&client_version=0.174.0")),
            Some(("codex".into(), "0.174.0".into()))
        );

        // Generic libraries do not pollute client version pills.
        assert_eq!(extract_client_cli(Some("curl/8.7.1"), None), None);
        assert_eq!(
            extract_client_cli(Some("Mozilla/5.0 (Macintosh; Intel Mac OS X)"), None),
            None
        );
        assert_eq!(extract_client_cli(Some("reqwest/0.12.9"), None), None);
    }
}

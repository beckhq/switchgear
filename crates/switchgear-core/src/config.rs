use crate::{ClusterRole, PeerConfig, RoutingPolicy};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Top-level TOML configuration for `switchgear` (non-secret; keys/tokens live in the vault).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SwitchgearConfig {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub providers: ProvidersConfig,
    #[serde(default)]
    pub routing: RoutingConfig,
    #[serde(default)]
    pub cluster: ClusterConfig,
    #[serde(default)]
    pub edge: EdgeConfig,
    #[serde(default)]
    pub compat: CompatConfig,
    #[serde(default)]
    pub sensors: SensorsConfig,
    #[serde(default)]
    pub oracle: OracleConfig,
    #[serde(default)]
    pub observability: ObservabilityConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProvidersConfig {
    #[serde(default)]
    pub anthropic: AnthropicProviderConfig,
    #[serde(default)]
    pub openai: OpenAiProviderConfig,
    #[serde(default)]
    pub gemini: UpstreamProviderConfig,
    #[serde(default)]
    pub xai: UpstreamProviderConfig,
    #[serde(default)]
    pub openrouter: UpstreamProviderConfig,
    #[serde(default)]
    pub vercel: UpstreamProviderConfig,
    #[serde(default)]
    pub typesafe: UpstreamProviderConfig,
    #[serde(default)]
    pub openai_compat: UpstreamProviderConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpstreamProviderConfig {
    /// Optional upstream API base URL override.
    #[serde(default)]
    pub base_url: Option<String>,
}

/// Optional read-only external CLI quota sensors (e.g. `agy -p "/usage"`).
/// Uses only documented vendor-supported CLI interfaces — never undocumented internal APIs.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SensorsConfig {
    #[serde(default)]
    pub antigravity: AntigravitySensorConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AntigravitySensorConfig {
    /// Poll the local unmodified `agy` CLI via `agy -p "/usage" --output-format json`.
    #[serde(default)]
    pub enabled: bool,
    /// Path or binary name for the Antigravity CLI (default: `"agy"`).
    #[serde(default)]
    pub binary: Option<String>,
    /// Display label on the dashboard (default: `"antigravity"`).
    #[serde(default = "default_antigravity_label")]
    pub label: String,
    /// Polling interval in seconds (default: 300s / 5m).
    #[serde(default = "default_sensor_interval_secs")]
    pub interval_secs: u64,
    /// Hard subprocess timeout in seconds (default: 20s).
    #[serde(default = "default_sensor_timeout_secs")]
    pub timeout_secs: u64,
}

impl Default for AntigravitySensorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            binary: None,
            label: default_antigravity_label(),
            interval_secs: default_sensor_interval_secs(),
            timeout_secs: default_sensor_timeout_secs(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AnthropicProviderConfig {
    /// Explicit OAuth client ID opt-in for Anthropic subscription OAuth flows.
    /// Falls back to `SWITCHGEAR_ANTHROPIC_OAUTH_CLIENT_ID` when omitted.
    #[serde(default)]
    pub oauth_client_id: Option<String>,
    /// Optional Anthropic API origin override (default: `https://api.anthropic.com`).
    #[serde(default)]
    pub base_url: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OpenAiProviderConfig {
    /// Optional OpenAI API base URL override for official API-key accounts
    /// (default: `https://api.openai.com`).
    #[serde(default)]
    pub base_url: Option<String>,
    /// Optional ChatGPT/Codex backend base URL override for OAuth subscription accounts
    /// (default: `https://chatgpt.com/backend-api/codex`).
    #[serde(default)]
    pub codex_base_url: Option<String>,
    /// Optional OpenAI OAuth token endpoint override
    /// (default: `https://auth.openai.com/oauth/token`).
    #[serde(default)]
    pub oauth_token_url: Option<String>,
    /// Explicit OAuth client ID opt-in for OpenAI Codex OAuth token refresh.
    /// Falls back to `SWITCHGEAR_OPENAI_OAUTH_CLIENT_ID` when omitted.
    #[serde(default)]
    pub oauth_client_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_bind_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub state_dir: Option<PathBuf>,
    #[serde(default = "default_shutdown_timeout")]
    pub shutdown_timeout_secs: u64,
    /// Enable Transparent Pass-Through Mode on loopback: unmodified local CLIs can route
    /// through the hub using their own upstream credentials without vault storage.
    #[serde(default)]
    pub passthrough: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: default_bind_host(),
            port: default_port(),
            state_dir: None,
            shutdown_timeout_secs: default_shutdown_timeout(),
            passthrough: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingConfig {
    #[serde(default)]
    pub policy: RoutingPolicy,
    #[serde(default = "default_true")]
    pub session_affinity: bool,
    #[serde(default = "default_affinity_ttl")]
    pub session_affinity_ttl_secs: u64,
    /// Utilization threshold at which an account with `allow_overage = false` is treated as exhausted.
    #[serde(default = "default_overage_guard_threshold")]
    pub overage_guard_threshold: f64,
    /// Maximum pre-stream failover attempts across distinct accounts for one request.
    #[serde(default = "default_max_failovers")]
    pub max_failover_attempts: usize,
    /// Cooldown duration (seconds) after an unexpected 429 when upstream gives no reset timestamp.
    #[serde(default = "default_fallback_cooldown")]
    pub fallback_cooldown_secs: u64,
    /// Wake-time quota reserve floors for background / overnight client keys.
    #[serde(default)]
    pub reserve: ReserveConfig,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            policy: RoutingPolicy::DrainExpiring,
            session_affinity: true,
            session_affinity_ttl_secs: default_affinity_ttl(),
            overage_guard_threshold: default_overage_guard_threshold(),
            max_failover_attempts: default_max_failovers(),
            fallback_cooldown_secs: default_fallback_cooldown(),
            reserve: ReserveConfig::default(),
        }
    }
}

/// Wake-time quota reserve policy for background/overnight traffic.
///
/// Interactive requests are never blocked by reserve floors; only requests marked
/// `background = true` obey these floors, and only when the quota window does not reset
/// before the next wake time (`active_start_hour:00:00` in `timezone`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReserveConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Timezone for wake/active hours: `"UTC"`, `"local"`, fixed offsets (`"-07:00"`,
    /// `"+05:30"`, `"UTC-7"`), or common IANA names (`"America/Los_Angeles"`,
    /// `"America/Denver"`, `"America/Chicago"`, `"America/New_York"`, `"Europe/London"`,
    /// `"Europe/Berlin"`, `"Asia/Tokyo"`).
    #[serde(default = "default_reserve_timezone")]
    pub timezone: String,
    /// Local hour (`0..=23`) when active/wake hours start (default: `8`).
    #[serde(default = "default_active_start_hour")]
    pub active_start_hour: u8,
    /// Local hour (`0..=23`) when active hours end (default: `22`).
    #[serde(default = "default_active_end_hour")]
    pub active_end_hour: u8,
    /// Fraction (`0.0..=1.0`) of weekly quota preserved for wake time (default: `0.25`).
    #[serde(default = "default_wake_reserve_floor")]
    pub wake_reserve_floor: f64,
    /// Fraction (`0.0..=1.0`) of 5h session quota preserved for background keys (default: `0.20`).
    #[serde(default = "default_session_reserve_floor")]
    pub session_reserve_floor: f64,
}

impl Default for ReserveConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            timezone: default_reserve_timezone(),
            active_start_hour: default_active_start_hour(),
            active_end_hour: default_active_end_hour(),
            wake_reserve_floor: default_wake_reserve_floor(),
            session_reserve_floor: default_session_reserve_floor(),
        }
    }
}

/// One candidate `(provider, model)` pair inside an oracle role matrix.
///
/// `provider` is a string so it accepts all pooled [`crate::ProviderKind`] names as well
/// as read-only CLI sensor identifiers such as `"antigravity"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleCandidate {
    pub provider: String,
    pub model: String,
}

/// Ordered candidate list for a single oracle role (e.g. `"author"`, `"reviewer"`, `"fast"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleMatrixEntry {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distinct_provider_from: Option<String>,
    #[serde(default)]
    pub candidates: Vec<RoleCandidate>,
}

/// Strict role-matrix configuration for the capacity oracle.
/// When `roles` is empty, built-in default roles are used.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleConfig {
    #[serde(default)]
    pub roles: Vec<RoleMatrixEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterConfig {
    #[serde(default = "default_node_id")]
    pub node_id: String,
    #[serde(default = "default_role")]
    pub role: ClusterRole,
    /// Advertised HTTPS/HTTP URL peers use to reach this hub (e.g. Tailscale Serve URL).
    #[serde(default)]
    pub advertise_url: Option<String>,
    /// Lower value = preferred Primary during planned failback.
    #[serde(default = "default_priority_u32")]
    pub priority: u32,
    #[serde(default = "default_heartbeat_ms")]
    pub heartbeat_interval_ms: u64,
    #[serde(default = "default_failover_ms")]
    pub failover_timeout_ms: u64,
    #[serde(default)]
    pub peers: Vec<PeerConfig>,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            node_id: default_node_id(),
            role: default_role(),
            advertise_url: None,
            priority: default_priority_u32(),
            heartbeat_interval_ms: default_heartbeat_ms(),
            failover_timeout_ms: default_failover_ms(),
            peers: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeConfig {
    /// Ordered hub endpoints to forward to (first healthy wins).
    #[serde(default)]
    pub hubs: Vec<String>,
    #[serde(default = "default_edge_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    #[serde(default = "default_edge_health_interval_ms")]
    pub health_check_interval_ms: u64,
}

impl Default for EdgeConfig {
    fn default() -> Self {
        Self {
            hubs: Vec::new(),
            connect_timeout_ms: default_edge_connect_timeout_ms(),
            health_check_interval_ms: default_edge_health_interval_ms(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CompatConfig {
    /// Expose read-only CLIProxy-compatible endpoints (`/v0/management/auth-files`)
    /// for drop-in T3 Code usage dashboard support.
    #[serde(default)]
    pub cliproxy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObservabilityConfig {
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default = "default_event_buffer")]
    pub routing_event_buffer: usize,
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self {
            log_level: default_log_level(),
            routing_event_buffer: default_event_buffer(),
        }
    }
}

fn default_bind_host() -> String {
    "127.0.0.1".to_string()
}
fn default_port() -> u16 {
    8317
}
fn default_shutdown_timeout() -> u64 {
    30
}
fn default_true() -> bool {
    true
}
fn default_affinity_ttl() -> u64 {
    3600
}
fn default_overage_guard_threshold() -> f64 {
    0.98
}
fn default_max_failovers() -> usize {
    3
}
fn default_fallback_cooldown() -> u64 {
    60
}
fn default_node_id() -> String {
    "local-node".to_string()
}
fn default_role() -> ClusterRole {
    ClusterRole::Standalone
}
fn default_priority_u32() -> u32 {
    10
}
fn default_heartbeat_ms() -> u64 {
    2000
}
fn default_failover_ms() -> u64 {
    8000
}
fn default_edge_connect_timeout_ms() -> u64 {
    1500
}
fn default_edge_health_interval_ms() -> u64 {
    3000
}
fn default_log_level() -> String {
    "info".to_string()
}
fn default_event_buffer() -> usize {
    200
}
fn default_antigravity_label() -> String {
    "antigravity".to_string()
}
fn default_sensor_interval_secs() -> u64 {
    300
}
fn default_sensor_timeout_secs() -> u64 {
    20
}
fn default_reserve_timezone() -> String {
    "UTC".to_string()
}
fn default_active_start_hour() -> u8 {
    8
}
fn default_active_end_hour() -> u8 {
    22
}
fn default_wake_reserve_floor() -> f64 {
    0.25
}
fn default_session_reserve_floor() -> f64 {
    0.20
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_round_trips_toml() {
        let cfg = SwitchgearConfig::default();
        assert_eq!(cfg.server.host, "127.0.0.1");
        assert_eq!(cfg.server.port, 8317);
        assert_eq!(cfg.routing.session_affinity_ttl_secs, 3600);
        assert!((cfg.routing.overage_guard_threshold - 0.98).abs() < f64::EPSILON);

        let serialized = toml::to_string_pretty(&cfg).expect("serialize toml");
        let parsed: SwitchgearConfig = toml::from_str(&serialized).expect("parse toml");
        assert_eq!(parsed.server.port, 8317);
        assert!(!parsed.server.passthrough);
        assert_eq!(parsed.providers.anthropic.oauth_client_id, None);
        assert_eq!(parsed.providers.anthropic.base_url, None);
        assert_eq!(parsed.providers.openai.base_url, None);
        assert_eq!(parsed.providers.openai.codex_base_url, None);
        assert_eq!(parsed.providers.openai.oauth_token_url, None);
        assert_eq!(parsed.providers.openai.oauth_client_id, None);
        assert_eq!(parsed.routing.policy, RoutingPolicy::DrainExpiring);
    }

    #[test]
    fn legacy_config_without_providers_or_passthrough_parses() {
        let legacy = r#"
[server]
host = "127.0.0.1"
port = 8317
"#;
        let parsed: SwitchgearConfig = toml::from_str(legacy).expect("parse legacy toml");
        assert!(!parsed.server.passthrough);
        assert!(parsed.providers.anthropic.oauth_client_id.is_none());
        assert!(parsed.providers.anthropic.base_url.is_none());
        assert!(parsed.providers.openai.base_url.is_none());
        assert!(parsed.providers.openai.codex_base_url.is_none());
        assert!(parsed.providers.openai.oauth_token_url.is_none());
        assert!(parsed.providers.openai.oauth_client_id.is_none());

        let with_new = r#"
[server]
host = "127.0.0.1"
port = 8317
passthrough = true

[providers.anthropic]
oauth_client_id = "custom-client-id"
base_url = "https://api.example.test"

[providers.openai]
base_url = "https://openai.example.test"
codex_base_url = "https://codex.example.test/backend-api/codex"
oauth_token_url = "https://auth.example.test/oauth/token"
oauth_client_id = "openai-client-id"
"#;
        let parsed: SwitchgearConfig = toml::from_str(with_new).expect("parse new toml");
        assert!(parsed.server.passthrough);
        assert_eq!(
            parsed.providers.anthropic.oauth_client_id.as_deref(),
            Some("custom-client-id")
        );
        assert_eq!(
            parsed.providers.anthropic.base_url.as_deref(),
            Some("https://api.example.test")
        );
        assert_eq!(
            parsed.providers.openai.base_url.as_deref(),
            Some("https://openai.example.test")
        );
        assert_eq!(
            parsed.providers.openai.codex_base_url.as_deref(),
            Some("https://codex.example.test/backend-api/codex")
        );
        assert_eq!(
            parsed.providers.openai.oauth_token_url.as_deref(),
            Some("https://auth.example.test/oauth/token")
        );
        assert_eq!(
            parsed.providers.openai.oauth_client_id.as_deref(),
            Some("openai-client-id")
        );
    }

    #[test]
    fn reserve_and_oracle_config_defaults_and_toml_round_trip() {
        let cfg = SwitchgearConfig::default();
        assert!(!cfg.routing.reserve.enabled);
        assert_eq!(cfg.routing.reserve.timezone, "UTC");
        assert_eq!(cfg.routing.reserve.active_start_hour, 8);
        assert_eq!(cfg.routing.reserve.active_end_hour, 22);
        assert!((cfg.routing.reserve.wake_reserve_floor - 0.25).abs() < f64::EPSILON);
        assert!((cfg.routing.reserve.session_reserve_floor - 0.20).abs() < f64::EPSILON);
        assert!(cfg.oracle.roles.is_empty());

        let raw = r#"
[routing.reserve]
enabled = true
timezone = "America/Los_Angeles"
active_start_hour = 7
active_end_hour = 21
wake_reserve_floor = 0.30
session_reserve_floor = 0.15

[[oracle.roles]]
name = "author"
candidates = [
  { provider = "anthropic", model = "claude-opus-5-5" },
  { provider = "antigravity", model = "gemini-4-neon" },
]

[[oracle.roles]]
name = "reviewer"
distinct_provider_from = "author"
candidates = [
  { provider = "openai", model = "gpt-6.3-astra" },
]
"#;
        let parsed: SwitchgearConfig = toml::from_str(raw).expect("parse reserve + oracle");
        assert!(parsed.routing.reserve.enabled);
        assert_eq!(parsed.routing.reserve.timezone, "America/Los_Angeles");
        assert_eq!(parsed.routing.reserve.active_start_hour, 7);
        assert_eq!(parsed.routing.reserve.active_end_hour, 21);
        assert!((parsed.routing.reserve.wake_reserve_floor - 0.30).abs() < f64::EPSILON);
        assert!((parsed.routing.reserve.session_reserve_floor - 0.15).abs() < f64::EPSILON);
        assert_eq!(parsed.oracle.roles.len(), 2);
        assert_eq!(parsed.oracle.roles[0].name, "author");
        assert_eq!(parsed.oracle.roles[0].distinct_provider_from, None);
        assert_eq!(parsed.oracle.roles[0].candidates.len(), 2);
        assert_eq!(parsed.oracle.roles[0].candidates[1].provider, "antigravity");
        assert_eq!(
            parsed.oracle.roles[1].distinct_provider_from.as_deref(),
            Some("author")
        );

        let reserialized = toml::to_string_pretty(&parsed).expect("reserialize");
        let reparsed: SwitchgearConfig = toml::from_str(&reserialized).expect("reparse");
        assert_eq!(reparsed.routing.reserve, parsed.routing.reserve);
        assert_eq!(reparsed.oracle, parsed.oracle);
    }
}

//! `switchgear`: single-binary LLM account router and HA pool (hub + edge).

mod client;
mod daemon;
mod doctor;
mod ops;
mod service;
mod setup;
mod util;

use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use std::process::ExitCode;
use switchgear_core::ClusterRole;
use util::{Result, config_path, load_config, load_config_or_default};

#[derive(Debug, Parser)]
#[command(
    name = "switchgear",
    version,
    about = "Single-binary Rust LLM account router and HA pool (hub + edge)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

/// `--config` shared by every command (`$SWITCHGEAR_CONFIG`, default
/// `~/.config/switchgear/config.toml`).
#[derive(Debug, Args, Clone)]
struct ConfigArg {
    #[arg(long, env = "SWITCHGEAR_CONFIG", global = true)]
    config: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Create or update this machine's config and state directory
    Init {
        #[arg(long, value_enum)]
        role: setup::InitRole,
        /// Standby: the primary hub's URL
        #[arg(long)]
        primary_url: Option<String>,
        /// Standby: the primary's node id (default: first label of --primary-url's host)
        #[arg(long)]
        primary_id: Option<String>,
        /// URL peers use to reach this hub (e.g. its Tailscale Serve URL)
        #[arg(long)]
        advertise_url: Option<String>,
        /// Edge: a hub URL (repeat, in priority order)
        #[arg(long = "hub")]
        hubs: Vec<String>,
        /// Standby: read the cluster PSK from stdin
        #[arg(long)]
        psk_stdin: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// This node's id (default: short hostname)
        #[arg(long)]
        node_id: Option<String>,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[command(flatten)]
        cfg: ConfigArg,
    },
    /// Run a hub (holds accounts; routes and proxies requests)
    Hub {
        /// Enable Transparent Pass-Through Mode on loopback (observe local CLIs with zero stored credentials)
        #[arg(long)]
        passthrough: bool,
        #[command(flatten)]
        cfg: ConfigArg,
    },
    /// Run an edge, or manage its key (`edge set-key --stdin`)
    Edge {
        #[command(subcommand)]
        action: Option<EdgeAction>,
        #[command(flatten)]
        cfg: ConfigArg,
    },
    /// Sign in a provider account
    Login {
        #[command(subcommand)]
        provider: LoginProvider,
    },
    /// Live pool status, quotas, and cluster role
    Status {
        #[arg(long)]
        json: bool,
        /// Hub base URL (default: the local daemon); key from $SWITCHGEAR_MANAGEMENT_KEY
        #[arg(long)]
        url: Option<String>,
        #[command(flatten)]
        cfg: ConfigArg,
    },
    /// Pool fuel gauge, burn rate, runway, and expiry-waste forecast
    Forecast {
        /// Filter to a single provider (e.g. anthropic)
        #[arg(long)]
        provider: Option<String>,
        #[arg(long)]
        json: bool,
        /// Hub base URL (default: the local daemon); key from $SWITCHGEAR_MANAGEMENT_KEY
        #[arg(long)]
        url: Option<String>,
        #[command(flatten)]
        cfg: ConfigArg,
    },
    /// Rolling token telemetry, prompt-cache savings, TTFT, and empirical capacity
    Telemetry {
        #[arg(long)]
        json: bool,
        /// Hub base URL (default: the local daemon); key from $SWITCHGEAR_MANAGEMENT_KEY
        #[arg(long)]
        url: Option<String>,
        #[command(flatten)]
        cfg: ConfigArg,
    },
    /// Read-only external CLI quota sensors (e.g. Antigravity `agy`)
    Sensors {
        /// Force an immediate refresh of configured external CLI sensors
        #[arg(long)]
        refresh: bool,
        #[arg(long)]
        json: bool,
        /// Hub base URL (default: the local daemon); key from $SWITCHGEAR_MANAGEMENT_KEY
        #[arg(long)]
        url: Option<String>,
        #[command(flatten)]
        cfg: ConfigArg,
    },
    /// Preflight checks: config, permissions, daemon, Tailscale, accounts, overage guard
    Doctor {
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        cfg: ConfigArg,
    },
    /// Inspect and steer routing
    Route {
        #[command(subcommand)]
        action: RouteAction,
        #[command(flatten)]
        cfg: ConfigArg,
    },
    /// Account management (API keys, Codex OAuth import, tags)
    Accounts {
        #[command(subcommand)]
        action: AccountsAction,
        #[command(flatten)]
        cfg: ConfigArg,
    },
    /// Client access keys
    Keys {
        #[command(subcommand)]
        action: KeysAction,
        #[command(flatten)]
        cfg: ConfigArg,
    },
    /// Primary/Standby cluster
    Peer {
        #[command(subcommand)]
        action: PeerAction,
        #[command(flatten)]
        cfg: ConfigArg,
    },
    /// Per-user background service (LaunchAgent / systemd --user); never uses sudo
    Service {
        #[command(subcommand)]
        action: ServiceAction,
        #[command(flatten)]
        cfg: ConfigArg,
    },
    /// The bundled agent skill
    Skill {
        #[command(subcommand)]
        action: SkillAction,
    },
}

#[derive(Debug, Subcommand)]
enum EdgeAction {
    /// Store this edge's client key, read from stdin
    SetKey {
        #[arg(long, required = true)]
        stdin: bool,
    },
}

#[derive(Debug, Subcommand)]
enum LoginProvider {
    /// Claude subscription (OAuth) or API-key account
    Claude {
        /// Print the sign-in URL instead of opening a browser
        #[arg(long)]
        no_browser: bool,
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        email: Option<String>,
        /// Relative plan size (e.g. 6.5 vs 20)
        #[arg(long)]
        capacity: Option<f64>,
        /// Add an API-key account, key read from stdin
        #[arg(long)]
        api_key_stdin: bool,
        /// Tag the account (repeatable or comma-separated, e.g. `--tag work`); scoped
        /// client keys can be limited to tags. Re-login without --tag keeps existing tags.
        #[arg(long = "tag")]
        tags: Vec<String>,
        #[command(flatten)]
        cfg: ConfigArg,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum PolicyArg {
    DrainExpiring,
    PacedBalance,
    FillFirst,
}

impl PolicyArg {
    fn as_str(self) -> &'static str {
        match self {
            Self::DrainExpiring => "drain-expiring",
            Self::PacedBalance => "paced-balance",
            Self::FillFirst => "fill-first",
        }
    }
}

#[derive(Debug, Subcommand)]
enum RouteAction {
    /// Explain how a request for MODEL would be routed right now
    Explain {
        #[arg(long)]
        model: String,
        #[arg(long, default_value = "anthropic")]
        provider: String,
        /// Explain as this client key would be routed (under its account scope)
        #[arg(long)]
        client: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Switch the routing policy live
    Policy {
        #[arg(value_enum)]
        policy: PolicyArg,
    },
    /// Prefer an account for a while
    Pin {
        account_id: String,
        /// e.g. 6h, 30m, 1d
        #[arg(long = "for")]
        duration: String,
    },
    /// Take an account out of rotation for a while
    Pause {
        account_id: String,
        #[arg(long = "for")]
        duration: String,
    },
    /// Remove a pin or pause
    Clear { account_id: String },
}

#[derive(Debug, Subcommand)]
enum KeysAction {
    /// Mint (or rotate) a client key; prints only the key, for piping
    Mint {
        name: String,
        /// Limit the key to these account ids (repeatable or comma-separated)
        #[arg(long = "allow-accounts")]
        allow_accounts: Vec<String>,
        /// Limit the key to accounts with any of these tags (repeatable or comma-separated)
        #[arg(long = "allow-tags")]
        allow_tags: Vec<String>,
    },
    /// List client key names and scopes (never values)
    List {
        #[arg(long)]
        json: bool,
    },
    /// Revoke a client key
    Revoke { name: String },
    /// Print the management key for the web console (pipe only, e.g. `| pbcopy`)
    Management,
}

#[derive(Debug, Subcommand)]
enum AccountsAction {
    /// Add an official provider API-key account (reads key from stdin or interactive prompt)
    AddKey {
        /// Provider name (anthropic, openai, gemini, xai, openrouter, vercel, typesafe, openai-compat)
        provider: String,
        /// Human-readable label for this account
        #[arg(long)]
        label: String,
        /// Optional per-account upstream base URL override (e.g. Ollama, vLLM, or custom gateway)
        #[arg(long)]
        base_url: Option<String>,
        /// Relative plan/rate-limit capacity weight (default: 1.0)
        #[arg(long)]
        capacity: Option<f64>,
        /// Allow routing into paid overage once subscription quota hits 100%
        #[arg(long)]
        allow_overage: bool,
        /// Tag the account (repeatable or comma-separated, e.g. `--tag work`)
        #[arg(long = "tag")]
        tags: Vec<String>,
        /// Read the API key from stdin without prompting
        #[arg(long)]
        api_key_stdin: bool,
    },
    /// Import OpenAI Codex subscription OAuth credentials from ~/.codex/auth.json or stdin
    ImportCodex {
        /// Human-readable label for this account
        #[arg(long)]
        label: String,
        /// Relative plan/rate-limit capacity weight (default: 1.0)
        #[arg(long)]
        capacity: Option<f64>,
        /// Allow routing into paid overage once subscription quota hits 100%
        #[arg(long)]
        allow_overage: bool,
        /// Tag the account (repeatable or comma-separated, e.g. `--tag work`)
        #[arg(long = "tag")]
        tags: Vec<String>,
        /// Read raw Codex auth.json from stdin (e.g. piped over ssh)
        #[arg(long, conflicts_with = "file")]
        stdin: bool,
        /// Path to Codex auth.json (default: ~/.codex/auth.json)
        #[arg(long, conflicts_with = "stdin")]
        file: Option<PathBuf>,
    },
    /// Replace an account's tags (repeatable or comma-separated), or clear them
    Tag {
        id: String,
        #[arg(required_unless_present = "clear", conflicts_with = "clear")]
        tags: Vec<String>,
        #[arg(long)]
        clear: bool,
    },
}

#[derive(Debug, Subcommand)]
enum PeerAction {
    /// Make this hub the cluster primary and create the cluster PSK
    Init {
        /// URL peers and edges use to reach this hub
        #[arg(long)]
        primary_url: Option<String>,
        /// A standby as <id>=<url> (repeatable)
        #[arg(long = "peer")]
        peers: Vec<String>,
    },
    /// Write the cluster PSK to stdout for piping to a standby (refuses a terminal)
    ExportPsk,
    /// Cluster roles, versions, and sync lag
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Planned failback: run on the standby that should become primary
    Failback,
    /// Transfer primary leadership to a specific hub
    Promote { hub_id: String },
    /// Run a live step-down + failback round-trip failover drill
    Drill {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ServiceAction {
    Install {
        #[arg(long, value_enum)]
        role: Option<service::ServiceRole>,
        #[arg(long)]
        dry_run: bool,
    },
    Stop {
        #[arg(long, value_enum)]
        role: Option<service::ServiceRole>,
        #[arg(long)]
        dry_run: bool,
    },
    Status {
        #[arg(long, value_enum)]
        role: Option<service::ServiceRole>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum SkillAction {
    /// Install SKILL.md (default: ~/.claude/skills/switchgear/SKILL.md)
    Install {
        #[arg(long)]
        dest: Option<PathBuf>,
    },
}

fn service_role(
    explicit: Option<service::ServiceRole>,
    cfg: &std::path::Path,
) -> service::ServiceRole {
    explicit.unwrap_or_else(|| match load_config_or_default(cfg) {
        Ok(c) if c.cluster.role == ClusterRole::Edge => service::ServiceRole::Edge,
        _ => service::ServiceRole::Hub,
    })
}

async fn dispatch(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        Commands::Init {
            role,
            primary_url,
            primary_id,
            advertise_url,
            hubs,
            psk_stdin,
            state_dir,
            node_id,
            host,
            port,
            cfg,
        } => {
            let path = config_path(cfg.config.as_deref())?;
            setup::init(
                &path,
                setup::InitArgs {
                    role,
                    primary_url,
                    primary_id,
                    advertise_url,
                    hubs,
                    psk_stdin,
                    state_dir,
                    node_id,
                    host,
                    port,
                },
            )
            .await?;
        }
        Commands::Hub { passthrough, cfg } => {
            let path = config_path(cfg.config.as_deref())?;
            let mut config = load_config(&path)?;
            if passthrough {
                config.server.passthrough = true;
            }
            daemon::run_hub(&path, config).await?;
        }
        Commands::Edge { action, cfg } => {
            let path = config_path(cfg.config.as_deref())?;
            match action {
                Some(EdgeAction::SetKey { .. }) => setup::edge_set_key(&path)?,
                None => daemon::run_edge(load_config(&path)?).await?,
            }
        }
        Commands::Login {
            provider:
                LoginProvider::Claude {
                    no_browser,
                    label,
                    email,
                    capacity,
                    api_key_stdin,
                    tags,
                    cfg,
                },
        } => {
            let path = config_path(cfg.config.as_deref())?;
            let tags = ops::parse_tags(&tags, "--tag")?;
            ops::login_claude(
                &path,
                ops::LoginArgs {
                    no_browser,
                    label,
                    email,
                    capacity,
                    api_key_stdin,
                    tags,
                },
            )
            .await?;
        }
        Commands::Status { json, url, cfg } => {
            let path = config_path(cfg.config.as_deref())?;
            ops::status(&path, json, url.as_deref()).await?;
        }
        Commands::Forecast {
            provider,
            json,
            url,
            cfg,
        } => {
            let path = config_path(cfg.config.as_deref())?;
            ops::forecast(&path, provider.as_deref(), json, url.as_deref()).await?;
        }
        Commands::Telemetry { json, url, cfg } => {
            let path = config_path(cfg.config.as_deref())?;
            ops::telemetry(&path, json, url.as_deref()).await?;
        }
        Commands::Sensors {
            refresh,
            json,
            url,
            cfg,
        } => {
            let path = config_path(cfg.config.as_deref())?;
            ops::sensors(&path, refresh, json, url.as_deref()).await?;
        }
        Commands::Doctor { json, cfg } => {
            let path = config_path(cfg.config.as_deref())?;
            if !doctor::doctor(&path, json).await? {
                return Ok(ExitCode::from(1));
            }
        }
        Commands::Route { action, cfg } => {
            let path = config_path(cfg.config.as_deref())?;
            match action {
                RouteAction::Explain {
                    model,
                    provider,
                    client,
                    json,
                } => ops::route_explain(&path, &model, &provider, client.as_deref(), json).await?,
                RouteAction::Policy { policy } => ops::route_policy(&path, policy.as_str()).await?,
                RouteAction::Pin {
                    account_id,
                    duration,
                } => ops::route_override(&path, &account_id, "pin", &duration).await?,
                RouteAction::Pause {
                    account_id,
                    duration,
                } => ops::route_override(&path, &account_id, "pause", &duration).await?,
                RouteAction::Clear { account_id } => ops::route_clear(&path, &account_id).await?,
            }
        }
        Commands::Keys { action, cfg } => {
            let path = config_path(cfg.config.as_deref())?;
            match action {
                KeysAction::Mint {
                    name,
                    allow_accounts,
                    allow_tags,
                } => {
                    let scope = ops::parse_scope(&allow_accounts, &allow_tags)?;
                    ops::keys_mint(&path, &name, scope).await?
                }
                KeysAction::List { json } => ops::keys_list(&path, json).await?,
                KeysAction::Revoke { name } => ops::keys_revoke(&path, &name).await?,
                KeysAction::Management => ops::keys_management(&path)?,
            }
        }
        Commands::Accounts { action, cfg } => {
            let path = config_path(cfg.config.as_deref())?;
            match action {
                AccountsAction::AddKey {
                    provider,
                    label,
                    base_url,
                    capacity,
                    allow_overage,
                    tags,
                    api_key_stdin,
                } => {
                    let tags = ops::parse_tags(&tags, "--tag")?;
                    ops::accounts_add_key(
                        &path,
                        ops::AddKeyArgs {
                            provider,
                            label,
                            base_url,
                            capacity,
                            allow_overage,
                            tags,
                            api_key_stdin,
                        },
                    )
                    .await?;
                }
                AccountsAction::ImportCodex {
                    label,
                    capacity,
                    allow_overage,
                    tags,
                    stdin,
                    file,
                } => {
                    let tags = ops::parse_tags(&tags, "--tag")?;
                    ops::accounts_import_codex(
                        &path,
                        ops::ImportCodexArgs {
                            label,
                            capacity,
                            allow_overage,
                            tags,
                            stdin,
                            file,
                        },
                    )
                    .await?;
                }
                AccountsAction::Tag { id, tags, clear } => {
                    let tags = if clear {
                        Vec::new()
                    } else {
                        ops::parse_tags(&tags, "tags")?
                    };
                    ops::accounts_tag(&path, &id, tags).await?
                }
            }
        }
        Commands::Peer { action, cfg } => {
            let path = config_path(cfg.config.as_deref())?;
            match action {
                PeerAction::Init { primary_url, peers } => {
                    setup::peer_init(&path, primary_url, peers).await?
                }
                PeerAction::ExportPsk => setup::export_psk(&path)?,
                PeerAction::Status { json } => ops::peer_status(&path, json).await?,
                PeerAction::Failback => ops::peer_failback(&path).await?,
                PeerAction::Promote { hub_id } => ops::peer_promote(&path, &hub_id).await?,
                PeerAction::Drill { json } => ops::peer_drill(&path, json).await?,
            }
        }
        Commands::Service { action, cfg } => {
            let path = config_path(cfg.config.as_deref())?;
            match action {
                ServiceAction::Install { role, dry_run } => {
                    service::install(service_role(role, &path), &path, dry_run)?
                }
                ServiceAction::Stop { role, dry_run } => {
                    service::stop(service_role(role, &path), dry_run)?
                }
                ServiceAction::Status { role, json } => {
                    let role = service_role(role, &path);
                    let (file, installed, running) = service::status(role)?;
                    if json {
                        println!(
                            "{}",
                            serde_json::json!({
                                "role": role.as_str(),
                                "file": file.display().to_string(),
                                "installed": installed,
                                "running": running,
                            })
                        );
                    } else {
                        println!(
                            "{} service: {}, {} ({})",
                            role.as_str(),
                            if installed {
                                "installed"
                            } else {
                                "not installed"
                            },
                            if running { "running" } else { "not running" },
                            file.display()
                        );
                    }
                }
            }
        }
        Commands::Skill {
            action: SkillAction::Install { dest },
        } => {
            setup::skill_install(dest)?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli).await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parses_documented_commands() {
        for args in [
            vec!["switchgear", "init", "--role", "hub"],
            vec![
                "switchgear",
                "init",
                "--role",
                "standby",
                "--primary-url",
                "https://hub.example.test:8317",
                "--psk-stdin",
            ],
            vec![
                "switchgear",
                "init",
                "--role",
                "edge",
                "--hub",
                "https://a.example.test",
                "--hub",
                "https://b.example.test",
            ],
            vec!["switchgear", "hub", "--config", "/tmp/c.toml"],
            vec!["switchgear", "edge"],
            vec!["switchgear", "edge", "set-key", "--stdin"],
            vec![
                "switchgear",
                "login",
                "claude",
                "--no-browser",
                "--label",
                "acct-a",
                "--capacity",
                "6.5",
            ],
            vec![
                "switchgear",
                "login",
                "claude",
                "--api-key-stdin",
                "--label",
                "k",
            ],
            vec!["switchgear", "status", "--json"],
            vec!["switchgear", "forecast"],
            vec![
                "switchgear",
                "forecast",
                "--provider",
                "anthropic",
                "--json",
            ],
            vec!["switchgear", "telemetry"],
            vec!["switchgear", "telemetry", "--json"],
            vec!["switchgear", "doctor", "--json"],
            vec![
                "switchgear",
                "route",
                "explain",
                "--model",
                "claude-opus-5-5",
                "--json",
            ],
            vec!["switchgear", "route", "policy", "drain-expiring"],
            vec!["switchgear", "route", "pin", "acct-a", "--for", "6h"],
            vec!["switchgear", "route", "pause", "acct-b", "--for", "12h"],
            vec!["switchgear", "route", "clear", "acct-a"],
            vec!["switchgear", "keys", "mint", "laptop"],
            vec!["switchgear", "keys", "list"],
            vec![
                "switchgear",
                "peer",
                "init",
                "--primary-url",
                "https://h.example.test:8317",
            ],
            vec!["switchgear", "peer", "export-psk"],
            vec!["switchgear", "peer", "status", "--json"],
            vec!["switchgear", "peer", "failback"],
            vec!["switchgear", "peer", "promote", "hub-b"],
            vec!["switchgear", "peer", "drill"],
            vec!["switchgear", "peer", "drill", "--json"],
            vec![
                "switchgear",
                "service",
                "install",
                "--role",
                "hub",
                "--dry-run",
            ],
            vec!["switchgear", "service", "stop"],
            vec!["switchgear", "service", "status", "--role", "edge"],
            vec!["switchgear", "skill", "install", "--dest", "/tmp/x"],
        ] {
            Cli::try_parse_from(&args).unwrap_or_else(|e| panic!("{args:?}: {e}"));
        }
        assert!(Cli::try_parse_from(["switchgear", "route", "policy", "random"]).is_err());
        assert!(Cli::try_parse_from(["switchgear", "accounts", "tag", "acct-a"]).is_err());
        assert!(
            Cli::try_parse_from(["switchgear", "accounts", "tag", "acct-a", "work", "--clear"])
                .is_err()
        );
    }

    #[test]
    fn parses_scoped_keys_tags_and_client_explain() {
        let cli = Cli::try_parse_from([
            "switchgear",
            "keys",
            "mint",
            "work-laptop",
            "--allow-accounts",
            "acct-a,acct-b",
            "--allow-tags",
            "work",
            "--allow-tags",
            "ci",
        ])
        .unwrap();
        match cli.command {
            Commands::Keys {
                action:
                    KeysAction::Mint {
                        name,
                        allow_accounts,
                        allow_tags,
                    },
                ..
            } => {
                assert_eq!(name, "work-laptop");
                let scope = ops::parse_scope(&allow_accounts, &allow_tags).unwrap();
                assert_eq!(scope.summary(), "accounts: acct-a, acct-b; tags: ci, work");
            }
            other => panic!("unexpected {other:?}"),
        }

        let cli = Cli::try_parse_from(["switchgear", "keys", "mint", "laptop"]).unwrap();
        match cli.command {
            Commands::Keys {
                action:
                    KeysAction::Mint {
                        allow_accounts,
                        allow_tags,
                        ..
                    },
                ..
            } => assert!(allow_accounts.is_empty() && allow_tags.is_empty()),
            other => panic!("unexpected {other:?}"),
        }

        let cli =
            Cli::try_parse_from(["switchgear", "accounts", "tag", "acct-a", "work", "ci"]).unwrap();
        match cli.command {
            Commands::Accounts {
                action: AccountsAction::Tag { id, tags, clear },
                ..
            } => {
                assert_eq!(id, "acct-a");
                assert_eq!(tags, vec!["work".to_string(), "ci".to_string()]);
                assert!(!clear);
            }
            other => panic!("unexpected {other:?}"),
        }
        let cli =
            Cli::try_parse_from(["switchgear", "accounts", "tag", "acct-a", "--clear"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Accounts {
                action: AccountsAction::Tag { clear: true, .. },
                ..
            }
        ));

        let cli = Cli::try_parse_from([
            "switchgear",
            "login",
            "claude",
            "--label",
            "acct-a",
            "--tag",
            "work",
            "--tag",
            "ci",
        ])
        .unwrap();
        match cli.command {
            Commands::Login {
                provider: LoginProvider::Claude { tags, .. },
            } => assert_eq!(tags, vec!["work".to_string(), "ci".to_string()]),
            other => panic!("unexpected {other:?}"),
        }

        let cli = Cli::try_parse_from([
            "switchgear",
            "route",
            "explain",
            "--model",
            "claude-opus-5-5",
            "--client",
            "work-laptop",
            "--json",
        ])
        .unwrap();
        match cli.command {
            Commands::Route {
                action: RouteAction::Explain { client, json, .. },
                ..
            } => {
                assert_eq!(client.as_deref(), Some("work-laptop"));
                assert!(json);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(Cli::try_parse_from(["switchgear", "edge", "set-key"]).is_err());
    }

    #[test]
    fn parses_v015_forecast_telemetry_and_peer_commands() {
        let cli = Cli::try_parse_from([
            "switchgear",
            "forecast",
            "--provider",
            "anthropic",
            "--json",
        ])
        .unwrap();
        match cli.command {
            Commands::Forecast {
                provider,
                json,
                url,
                ..
            } => {
                assert_eq!(provider.as_deref(), Some("anthropic"));
                assert!(json);
                assert!(url.is_none());
            }
            other => panic!("unexpected {other:?}"),
        }

        let cli = Cli::try_parse_from(["switchgear", "telemetry", "--json"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Telemetry {
                json: true,
                url: None,
                ..
            }
        ));

        let cli = Cli::try_parse_from(["switchgear", "peer", "promote", "hub-2"]).unwrap();
        match cli.command {
            Commands::Peer {
                action: PeerAction::Promote { hub_id },
                ..
            } => assert_eq!(hub_id, "hub-2"),
            other => panic!("unexpected {other:?}"),
        }

        let cli = Cli::try_parse_from(["switchgear", "peer", "drill", "--json"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Peer {
                action: PeerAction::Drill { json: true },
                ..
            }
        ));

        assert!(Cli::try_parse_from(["switchgear", "peer", "promote"]).is_err());
    }

    #[test]
    fn parses_v016_add_key_and_hub_passthrough() {
        let cli = Cli::try_parse_from([
            "switchgear",
            "accounts",
            "add-key",
            "anthropic",
            "--label",
            "work-api",
            "--capacity",
            "5",
            "--allow-overage",
            "--tag",
            "work",
            "--tag",
            "prod,ci",
            "--api-key-stdin",
        ])
        .unwrap();
        match cli.command {
            Commands::Accounts {
                action:
                    AccountsAction::AddKey {
                        provider,
                        label,
                        base_url,
                        capacity,
                        allow_overage,
                        tags,
                        api_key_stdin,
                    },
                ..
            } => {
                assert_eq!(provider, "anthropic");
                assert_eq!(label, "work-api");
                assert!(base_url.is_none());
                assert_eq!(capacity, Some(5.0));
                assert!(allow_overage);
                assert!(api_key_stdin);
                assert_eq!(
                    ops::parse_tags(&tags, "--tag").unwrap(),
                    vec!["ci", "prod", "work"]
                );
            }
            other => panic!("unexpected {other:?}"),
        }

        // Raw API key must never be accepted as a CLI flag.
        assert!(
            Cli::try_parse_from([
                "switchgear",
                "accounts",
                "add-key",
                "anthropic",
                "--label",
                "work-api",
                "--api-key",
                "sk-ant-secret",
            ])
            .is_err()
        );
        // --label is required.
        assert!(Cli::try_parse_from(["switchgear", "accounts", "add-key", "anthropic"]).is_err());

        let cli = Cli::try_parse_from(["switchgear", "hub", "--passthrough"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Hub {
                passthrough: true,
                ..
            }
        ));

        let cli = Cli::try_parse_from(["switchgear", "hub"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Hub {
                passthrough: false,
                ..
            }
        ));
    }

    #[test]
    fn parses_v02_add_key_base_url_and_sensors_commands() {
        let cli = Cli::try_parse_from([
            "switchgear",
            "accounts",
            "add-key",
            "openai-compat",
            "--label",
            "local-vllm",
            "--base-url",
            "http://127.0.0.1:8000/v1",
            "--api-key-stdin",
        ])
        .unwrap();
        match cli.command {
            Commands::Accounts {
                action:
                    AccountsAction::AddKey {
                        provider,
                        label,
                        base_url,
                        api_key_stdin,
                        ..
                    },
                ..
            } => {
                assert_eq!(provider, "openai-compat");
                assert_eq!(label, "local-vllm");
                assert_eq!(base_url.as_deref(), Some("http://127.0.0.1:8000/v1"));
                assert!(api_key_stdin);
            }
            other => panic!("unexpected {other:?}"),
        }

        let cli = Cli::try_parse_from(["switchgear", "sensors"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Sensors {
                refresh: false,
                json: false,
                url: None,
                ..
            }
        ));

        let cli = Cli::try_parse_from(["switchgear", "sensors", "--refresh", "--json"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Sensors {
                refresh: true,
                json: true,
                url: None,
                ..
            }
        ));
    }

    #[test]
    fn parses_accounts_import_codex_variants() {
        let cli = Cli::try_parse_from([
            "switchgear",
            "accounts",
            "import-codex",
            "--label",
            "codex-main",
            "--capacity",
            "4.5",
            "--allow-overage",
            "--tag",
            "work,codex",
            "--stdin",
        ])
        .unwrap();
        match cli.command {
            Commands::Accounts {
                action:
                    AccountsAction::ImportCodex {
                        label,
                        capacity,
                        allow_overage,
                        tags,
                        stdin,
                        file,
                    },
                ..
            } => {
                assert_eq!(label, "codex-main");
                assert_eq!(capacity, Some(4.5));
                assert!(allow_overage);
                assert!(stdin);
                assert!(file.is_none());
                assert_eq!(
                    ops::parse_tags(&tags, "--tag").unwrap(),
                    vec!["codex", "work"]
                );
            }
            other => panic!("unexpected {other:?}"),
        }

        let cli = Cli::try_parse_from([
            "switchgear",
            "accounts",
            "import-codex",
            "--label",
            "codex-file",
            "--file",
            "/tmp/codex-auth.json",
        ])
        .unwrap();
        match cli.command {
            Commands::Accounts {
                action:
                    AccountsAction::ImportCodex {
                        label,
                        capacity,
                        allow_overage,
                        stdin,
                        file,
                        ..
                    },
                ..
            } => {
                assert_eq!(label, "codex-file");
                assert!(capacity.is_none());
                assert!(!allow_overage);
                assert!(!stdin);
                assert_eq!(file, Some(PathBuf::from("/tmp/codex-auth.json")));
            }
            other => panic!("unexpected {other:?}"),
        }

        // Default (neither --stdin nor --file) parses cleanly.
        assert!(
            Cli::try_parse_from(["switchgear", "accounts", "import-codex", "--label", "codex"])
                .is_ok()
        );
        // --stdin and --file conflict.
        assert!(
            Cli::try_parse_from([
                "switchgear",
                "accounts",
                "import-codex",
                "--label",
                "codex",
                "--stdin",
                "--file",
                "/tmp/auth.json",
            ])
            .is_err()
        );
        // --label is required.
        assert!(Cli::try_parse_from(["switchgear", "accounts", "import-codex"]).is_err());
    }
}

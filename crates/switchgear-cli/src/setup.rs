//! `init`, `peer init|export-psk`, `edge set-key`, `skill install`.

use crate::client::{Api, local_hub, open_existing_store, open_store};
use crate::daemon::EDGE_KEY_FILE;
use crate::util::{
    CliError, Result, check_url, err, expand, host_label, load_config_or_default,
    read_stdin_secret, sanitize_id, save_config, short_hostname, state_dir, stdout_is_terminal,
};
use serde_json::json;
use std::io::Write;
use std::path::{Path, PathBuf};
use switchgear_core::{ClusterRole, PeerConfig, SecretString, SwitchgearConfig};
use switchgear_store::{VaultCrypto, atomic_write, ensure_private_dir};

/// The bundled agent skill.
pub const SKILL_MD: &str = include_str!("../../../skills/switchgear/SKILL.md");

/// Default priority of a Standby (Primary keeps the config default, 10): lower wins failback.
const STANDBY_PRIORITY: u32 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum InitRole {
    Hub,
    Standby,
    Edge,
}

pub struct InitArgs {
    pub role: InitRole,
    pub primary_url: Option<String>,
    pub primary_id: Option<String>,
    pub advertise_url: Option<String>,
    pub hubs: Vec<String>,
    pub psk_stdin: bool,
    pub state_dir: Option<PathBuf>,
    pub node_id: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
}

fn node_id_for(config: &SwitchgearConfig, flag: Option<&str>) -> Result<String> {
    if let Some(id) = flag {
        let id = sanitize_id(id);
        if id.is_empty() {
            return err("--node-id must contain letters or digits");
        }
        return Ok(id);
    }
    let current = &config.cluster.node_id;
    if current != &SwitchgearConfig::default().cluster.node_id && !current.is_empty() {
        return Ok(current.clone());
    }
    Ok(short_hostname())
}

/// Builds the config `init` would write, without touching disk (unit-testable).
pub fn apply_init(mut config: SwitchgearConfig, args: &InitArgs) -> Result<SwitchgearConfig> {
    config.cluster.node_id = node_id_for(&config, args.node_id.as_deref())?;
    if let Some(dir) = &args.state_dir {
        config.server.state_dir = Some(expand(dir)?);
    }
    if let Some(host) = &args.host {
        config.server.host = host.clone();
    }
    if let Some(port) = args.port {
        config.server.port = port;
    }
    if let Some(url) = &args.advertise_url {
        config.cluster.advertise_url = Some(check_url(url)?);
    }
    match args.role {
        InitRole::Hub => {
            // Re-running init on a configured Primary keeps it Primary.
            if !matches!(config.cluster.role, ClusterRole::Primary) {
                config.cluster.role = ClusterRole::Standalone;
            }
        }
        InitRole::Standby => {
            let Some(url) = &args.primary_url else {
                return err("--role standby needs --primary-url");
            };
            let url = check_url(url)?;
            let id = match &args.primary_id {
                Some(id) => sanitize_id(id),
                None => host_label(&url).unwrap_or_else(|| "primary".into()),
            };
            if id == config.cluster.node_id {
                return err(format!(
                    "the primary's id ({id}) equals this node's id; pass --node-id or --primary-id"
                ));
            }
            config.cluster.role = ClusterRole::Standby;
            if config.cluster.priority <= SwitchgearConfig::default().cluster.priority {
                config.cluster.priority = STANDBY_PRIORITY;
            }
            upsert_peer(
                &mut config,
                PeerConfig {
                    id,
                    url,
                    priority: SwitchgearConfig::default().cluster.priority,
                },
            );
        }
        InitRole::Edge => {
            for hub in &args.hubs {
                let hub = check_url(hub)?;
                if !config.edge.hubs.contains(&hub) {
                    config.edge.hubs.push(hub);
                }
            }
            if config.edge.hubs.is_empty() {
                return err("--role edge needs at least one --hub <url>");
            }
            config.cluster.role = ClusterRole::Edge;
        }
    }
    Ok(config)
}

fn upsert_peer(config: &mut SwitchgearConfig, peer: PeerConfig) {
    config
        .cluster
        .peers
        .retain(|p| p.id != peer.id && p.url != peer.url);
    config.cluster.peers.push(peer);
}

pub async fn init(config_path: &Path, args: InitArgs) -> Result<()> {
    if args.psk_stdin && args.role != InitRole::Standby {
        return err("--psk-stdin is only used with --role standby");
    }
    if args.role == InitRole::Standby && !args.psk_stdin {
        return err("--role standby needs the cluster PSK on stdin: \
             `switchgear peer export-psk | ssh <standby> 'switchgear init --role standby --primary-url <url> --psk-stdin'`");
    }
    let existing = load_config_or_default(config_path)?;
    let config = apply_init(existing, &args)?;
    // Read the secret before writing anything, so a missing PSK leaves no half-setup.
    let psk = if args.psk_stdin {
        let psk = read_stdin_secret("cluster PSK")?;
        VaultCrypto::from_psk(&psk)?;
        Some(psk)
    } else {
        None
    };
    if psk.is_some() && local_hub(&config).await.is_some() {
        return err(
            "a hub is running on this machine; stop it first (`switchgear service stop`) so the PSK is not overwritten",
        );
    }

    save_config(config_path, &config)?;
    let dir = state_dir(&config)?;
    ensure_private_dir(&dir)?;
    if config.cluster.role != ClusterRole::Edge {
        let store = open_store(&config)?;
        if let Some(psk) = psk {
            store.set_cluster_psk(Some(psk))?;
        }
    }

    println!("config:    {}", config_path.display());
    println!("state dir: {}", dir.display());
    println!("node id:   {}", config.cluster.node_id);
    println!("role:      {}", config.cluster.role);
    match config.cluster.role {
        ClusterRole::Edge => {
            println!("hubs:      {}", config.edge.hubs.join(", "));
            println!(
                "next: ssh <primary> 'switchgear keys mint {}' | switchgear edge set-key --stdin",
                config.cluster.node_id
            );
        }
        ClusterRole::Standby => {
            println!("next: switchgear service install --role hub");
        }
        _ => println!("next: switchgear login claude --no-browser --label <name> --capacity <x>"),
    }
    Ok(())
}

/// `peer init`: turns this hub into the cluster Primary and ensures a PSK exists.
pub async fn peer_init(
    config_path: &Path,
    primary_url: Option<String>,
    peers: Vec<String>,
) -> Result<()> {
    let mut config = load_config_or_default(config_path)?;
    if config.cluster.role == ClusterRole::Edge {
        return err("this machine is configured as an edge; peers are hubs");
    }
    if config.cluster.node_id == SwitchgearConfig::default().cluster.node_id {
        config.cluster.node_id = short_hostname();
    }
    if let Some(url) = primary_url {
        config.cluster.advertise_url = Some(check_url(&url)?);
    }
    if config.cluster.advertise_url.is_none() {
        return err("--primary-url is required: the URL peers and edges use to reach this hub");
    }
    for raw in peers {
        let (id, url) = raw
            .split_once('=')
            .ok_or_else(|| CliError(format!("--peer {raw:?} must look like <id>=<url>")))?;
        let id = sanitize_id(id);
        if id.is_empty() || id == config.cluster.node_id {
            return err(format!("--peer {raw:?} has an invalid id"));
        }
        upsert_peer(
            &mut config,
            PeerConfig {
                id,
                url: check_url(url)?,
                priority: STANDBY_PRIORITY,
            },
        );
    }
    config.cluster.role = ClusterRole::Primary;

    let running = local_hub(&config).await.is_some();
    let created = if running {
        Api::new(&config, None)?
            .post("/cluster/psk", &json!({}))
            .await?["created"]
            .as_bool()
            .unwrap_or(false)
    } else {
        let store = open_store(&config)?;
        if store.key_ring().cluster_psk.is_none() {
            store.set_cluster_psk(Some(VaultCrypto::generate_psk()))?;
            true
        } else {
            false
        }
    };
    save_config(config_path, &config)?;
    println!(
        "{} is the cluster primary at {}",
        config.cluster.node_id,
        config.cluster.advertise_url.as_deref().unwrap_or_default()
    );
    println!(
        "cluster PSK: {}",
        if created {
            "created"
        } else {
            "already present"
        }
    );
    if config.cluster.peers.is_empty() {
        println!("note: add each standby with `switchgear peer init --peer <id>=<url>`");
    }
    if running {
        println!(
            "restart the hub to apply the role change: `switchgear service install --role hub`"
        );
    }
    Ok(())
}

/// `peer export-psk`: writes the PSK to stdout for piping. Refuses to print to a terminal.
pub fn export_psk(config_path: &Path) -> Result<()> {
    if stdout_is_terminal() {
        return err(
            "refusing to print the cluster PSK to a terminal; pipe it, e.g. \
             `switchgear peer export-psk | ssh <standby> 'switchgear init --role standby --primary-url <url> --psk-stdin'`",
        );
    }
    let config = load_config_or_default(config_path)?;
    let store = open_existing_store(&config)?;
    let Some(psk) = store.key_ring().cluster_psk else {
        return err("no cluster PSK yet; run `switchgear peer init --primary-url <url>` first");
    };
    let mut out = std::io::stdout().lock();
    writeln!(out, "{}", psk.expose_secret())?;
    out.flush()?;
    Ok(())
}

/// `edge set-key --stdin`: stores this edge's client key (`0600`).
pub fn edge_set_key(config_path: &Path) -> Result<()> {
    let config = load_config_or_default(config_path)?;
    let key = read_stdin_secret("client key")?;
    let dir = state_dir(&config)?;
    ensure_private_dir(&dir)?;
    let path = dir.join(EDGE_KEY_FILE);
    let line = SecretString::new(format!("{}\n", key.expose_secret()));
    atomic_write(&path, line.expose_secret().as_bytes())?;
    eprintln!(
        "edge key saved to {} (restart the edge to use it: `switchgear service install --role edge`)",
        path.display()
    );
    Ok(())
}

pub fn default_skill_dest() -> Result<PathBuf> {
    Ok(crate::util::home()?.join(".claude/skills/switchgear/SKILL.md"))
}

/// `skill install`: writes the bundled SKILL.md. `dest` may be a directory or a `.md` path.
pub fn skill_install(dest: Option<PathBuf>) -> Result<PathBuf> {
    let path = match dest {
        Some(d) => {
            let d = expand(&d)?;
            if d.extension().is_some_and(|e| e == "md") {
                d
            } else {
                d.join("SKILL.md")
            }
        }
        None => default_skill_dest()?,
    };
    if std::fs::read_to_string(&path).is_ok_and(|old| old == SKILL_MD) {
        println!("skill already up to date at {}", path.display());
        return Ok(path);
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("md.tmp");
    std::fs::write(&tmp, SKILL_MD)?;
    std::fs::rename(&tmp, &path)?;
    println!("skill installed at {}", path.display());
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(role: InitRole) -> InitArgs {
        InitArgs {
            role,
            primary_url: None,
            primary_id: None,
            advertise_url: None,
            hubs: vec![],
            psk_stdin: false,
            state_dir: None,
            node_id: Some("node-a".into()),
            host: None,
            port: None,
        }
    }

    #[test]
    fn init_hub_standby_edge_configs() {
        let hub = apply_init(SwitchgearConfig::default(), &args(InitRole::Hub)).unwrap();
        assert_eq!(hub.cluster.role, ClusterRole::Standalone);
        assert_eq!(hub.cluster.node_id, "node-a");

        let mut a = args(InitRole::Standby);
        assert!(apply_init(SwitchgearConfig::default(), &a).is_err());
        a.primary_url = Some("https://hub-one.example.test:8317/".into());
        let sb = apply_init(SwitchgearConfig::default(), &a).unwrap();
        assert_eq!(sb.cluster.role, ClusterRole::Standby);
        assert_eq!(sb.cluster.peers.len(), 1);
        assert_eq!(sb.cluster.peers[0].id, "hub-one");
        assert_eq!(sb.cluster.peers[0].url, "https://hub-one.example.test:8317");
        assert!(sb.cluster.priority > sb.cluster.peers[0].priority);
        // Idempotent: running again does not duplicate the peer.
        let again = apply_init(sb, &a).unwrap();
        assert_eq!(again.cluster.peers.len(), 1);

        let mut e = args(InitRole::Edge);
        assert!(apply_init(SwitchgearConfig::default(), &e).is_err());
        e.hubs = vec![
            "https://a.example.test".into(),
            "https://b.example.test".into(),
        ];
        let edge = apply_init(SwitchgearConfig::default(), &e).unwrap();
        assert_eq!(edge.cluster.role, ClusterRole::Edge);
        assert_eq!(edge.edge.hubs.len(), 2);
        let edge = apply_init(edge, &e).unwrap();
        assert_eq!(edge.edge.hubs.len(), 2);
        e.hubs = vec!["not-a-url".into()];
        assert!(apply_init(SwitchgearConfig::default(), &e).is_err());
    }

    #[test]
    fn re_init_keeps_primary_role() {
        let mut c = SwitchgearConfig::default();
        c.cluster.role = ClusterRole::Primary;
        let c = apply_init(c, &args(InitRole::Hub)).unwrap();
        assert_eq!(c.cluster.role, ClusterRole::Primary);
    }

    #[test]
    fn skill_is_bundled_and_installs_idempotently() {
        assert!(SKILL_MD.contains("name: switchgear"));
        let dir = std::env::temp_dir().join(format!("sg-cli-skill-{}", std::process::id()));
        let path = skill_install(Some(dir.clone())).unwrap();
        assert_eq!(path, dir.join("SKILL.md"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), SKILL_MD);
        skill_install(Some(dir.clone())).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

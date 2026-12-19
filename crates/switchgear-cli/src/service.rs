//! `switchgear service install|stop|status`: per-user LaunchAgent (macOS) or systemd user
//! unit (Linux). Never runs sudo.
//!
//! On macOS a LaunchAgent only comes back after a reboot if macOS loads it at login, which it
//! does for `Aqua` agents in the `gui/<uid>` domain. Accounts with no GUI session (headless
//! servers) have no `gui/` domain: their agent runs as `Background` in `user/<uid>`, which
//! macOS never reloads at boot. `install --boot` covers them with a LaunchDaemon that runs as
//! the user; switchgear writes it and prints the `sudo` commands that install it.

use crate::util::{CliError, Result, err, home};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ServiceRole {
    Hub,
    Edge,
}

impl ServiceRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hub => "hub",
            Self::Edge => "edge",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    MacOs,
    Linux,
}

impl Platform {
    pub fn current() -> Result<Self> {
        match std::env::consts::OS {
            "macos" => Ok(Self::MacOs),
            "linux" => Ok(Self::Linux),
            other => err(format!("service install is not supported on {other}")),
        }
    }
}

/// Which macOS session a LaunchAgent is loaded into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacSession {
    /// `gui/<uid>`: macOS loads it again at every GUI login, so it survives reboots.
    Aqua,
    /// `user/<uid>`: for accounts with no GUI session. Runs until the next reboot.
    Background,
}

impl MacSession {
    fn domain(self, uid: &str) -> String {
        match self {
            Self::Aqua => format!("gui/{uid}"),
            Self::Background => format!("user/{uid}"),
        }
    }
}

pub fn launchd_label(role: ServiceRole) -> String {
    format!("dev.switchgear.{}", role.as_str())
}

/// Where `install --boot` asks the user to put the LaunchDaemon (root-owned; needs sudo).
pub fn daemon_file(role: ServiceRole) -> PathBuf {
    Path::new("/Library/LaunchDaemons").join(format!("{}.plist", launchd_label(role)))
}

pub fn systemd_unit_name(role: ServiceRole) -> String {
    format!("switchgear-{}.service", role.as_str())
}

pub fn service_file(platform: Platform, role: ServiceRole) -> Result<PathBuf> {
    let home = home()?;
    Ok(match platform {
        Platform::MacOs => home
            .join("Library/LaunchAgents")
            .join(format!("{}.plist", launchd_label(role))),
        Platform::Linux => home
            .join(".config/systemd/user")
            .join(systemd_unit_name(role)),
    })
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// The `Label` and `ProgramArguments` keys shared by the agent and daemon plists.
fn launchd_program_xml(role: ServiceRole, exe: &Path, config: &Path) -> String {
    let label = launchd_label(role);
    let args = [
        exe.display().to_string(),
        role.as_str().to_string(),
        "--config".to_string(),
        config.display().to_string(),
    ];
    let args_xml: String = args
        .iter()
        .map(|a| format!("    <string>{}</string>\n", xml_escape(a)))
        .collect();
    format!(
        "  <key>Label</key>\n  <string>{label}</string>\n  <key>ProgramArguments</key>\n  <array>\n{args_xml}  </array>\n"
    )
}

/// LaunchAgent plist running `exe <role> --config <config>`, restarted if it exits.
///
/// `Aqua` leaves out `LimitLoadToSessionType` (its default), which is what macOS loads at
/// login; `Background` sets it, which `launchctl` requires for the `user/<uid>` domain.
pub fn render_launchd_plist(
    role: ServiceRole,
    exe: &Path,
    config: &Path,
    log_dir: &Path,
    session: MacSession,
) -> String {
    let program = launchd_program_xml(role, exe, config);
    let session_xml = match session {
        MacSession::Aqua => "",
        MacSession::Background => {
            "  <key>LimitLoadToSessionType</key>\n  <string>Background</string>\n"
        }
    };
    let log = log_dir.join(format!("{}.log", role.as_str()));
    let log = xml_escape(&log.display().to_string());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
{program}{session_xml}  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>5</integer>
  <key>ProcessType</key>
  <string>Background</string>
  <key>StandardOutPath</key>
  <string>{log}</string>
  <key>StandardErrorPath</key>
  <string>{log}</string>
</dict>
</plist>
"#
    )
}

/// LaunchDaemon plist for `install --boot`: starts at boot, before anyone logs in, and runs
/// `exe <role> --config <config>` as `user` (never as root), with `HOME` set to `home`.
pub fn render_launchd_daemon_plist(
    role: ServiceRole,
    exe: &Path,
    config: &Path,
    log_dir: &Path,
    user: &str,
    home: &Path,
) -> String {
    let program = launchd_program_xml(role, exe, config);
    let user = xml_escape(user);
    let home = xml_escape(&home.display().to_string());
    let path =
        format!("{home}/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin");
    let log = log_dir.join(format!("{}.log", role.as_str()));
    let log = xml_escape(&log.display().to_string());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
{program}  <key>UserName</key>
  <string>{user}</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>HOME</key>
    <string>{home}</string>
    <key>USER</key>
    <string>{user}</string>
    <key>PATH</key>
    <string>{path}</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>5</integer>
  <key>ProcessType</key>
  <string>Background</string>
  <key>StandardOutPath</key>
  <string>{log}</string>
  <key>StandardErrorPath</key>
  <string>{log}</string>
</dict>
</plist>
"#
    )
}

/// POSIX shell quoting for the commands `install --boot` prints for the user to run.
fn sh_quote(s: &str) -> String {
    let safe = |c: char| c.is_ascii_alphanumeric() || "/._-+:@%=,".contains(c);
    if !s.is_empty() && s.chars().all(safe) {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

/// systemd quoting: wrap in double quotes, escaping `\`, `"`, `%` (specifier) and `$`
/// (environment expansion), so the argument reaches the process byte for byte.
///
/// Control characters (newline, carriage return, NUL, ...) cannot be represented safely
/// on a unit file line, so they are refused rather than escaped.
fn systemd_quote(s: &str) -> Result<String> {
    if s.chars().any(char::is_control) {
        return err(format!(
            "path {s:?} contains a control character; a systemd unit cannot hold it safely"
        ));
    }
    let escaped = s
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%")
        .replace('$', "$$");
    Ok(format!("\"{escaped}\""))
}

/// systemd user unit running `exe <role> --config <config>`.
///
/// Fails if either path contains a control character.
pub fn render_systemd_unit(role: ServiceRole, exe: &Path, config: &Path) -> Result<String> {
    let exe = systemd_quote(&exe.display().to_string())?;
    let config = systemd_quote(&config.display().to_string())?;
    Ok(format!(
        "[Unit]\n\
         Description=switchgear {role} (LLM account router)\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={exe} {role} --config {config}\n\
         Restart=on-failure\n\
         RestartSec=3\n\
         TimeoutStopSec=40\n\
         NoNewPrivileges=true\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n",
        role = role.as_str(),
    ))
}

fn id(flag: &str) -> Result<String> {
    let out = Command::new("id").arg(flag).output()?;
    if !out.status.success() {
        return err(format!("`id {flag}` failed"));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn uid() -> Result<String> {
    id("-u")
}

/// Whether `launchctl print <target>` succeeds (a domain exists, or a service is loaded).
fn launchctl_has(target: &str) -> bool {
    run("launchctl", &["print", target]).is_ok_and(|o| o.status.success())
}

/// `Aqua` when this user has a GUI login session (a `gui/<uid>` domain), else `Background`.
fn current_mac_session(uid: &str) -> MacSession {
    if launchctl_has(&format!("gui/{uid}")) {
        MacSession::Aqua
    } else {
        MacSession::Background
    }
}

fn run(cmd: &str, args: &[&str]) -> Result<std::process::Output> {
    Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| CliError(format!("cannot run {cmd}: {e}")))
}

fn run_checked(cmd: &str, args: &[&str]) -> Result<()> {
    let out = run(cmd, args)?;
    if !out.status.success() {
        return err(format!(
            "`{cmd} {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

/// The commands `install` runs, for `--dry-run` and the real thing alike.
pub fn install_commands(
    platform: Platform,
    role: ServiceRole,
    file: &Path,
    session: MacSession,
) -> Vec<Vec<String>> {
    match platform {
        Platform::MacOs => {
            let domain = session.domain("$UID");
            vec![
                vec![
                    "launchctl".into(),
                    "bootout".into(),
                    format!("{domain}/{}", launchd_label(role)),
                ],
                vec![
                    "launchctl".into(),
                    "bootstrap".into(),
                    domain,
                    file.display().to_string(),
                ],
            ]
        }
        Platform::Linux => vec![
            vec!["systemctl".into(), "--user".into(), "daemon-reload".into()],
            vec![
                "systemctl".into(),
                "--user".into(),
                "enable".into(),
                systemd_unit_name(role),
            ],
            vec![
                "systemctl".into(),
                "--user".into(),
                "restart".into(),
                systemd_unit_name(role),
            ],
        ],
    }
}

/// Maps a versioned Homebrew Cellar executable (`<prefix>/Cellar/<formula>/<ver>/bin/<name>`)
/// back to its stable `<prefix>/opt/<formula>/bin/<name>` or `<prefix>/bin/<name>` symlink when
/// that symlink points to the same binary, so `brew upgrade` never breaks installed LaunchAgents
/// or systemd units when Homebrew cleans up the previous Cellar version.
fn stable_service_exe(canonical: &Path) -> PathBuf {
    let Some(bin_name) = canonical.file_name() else {
        return canonical.to_path_buf();
    };
    let Some(bin_dir) = canonical.parent() else {
        return canonical.to_path_buf();
    };
    if bin_dir.file_name().and_then(|s| s.to_str()) != Some("bin") {
        return canonical.to_path_buf();
    }
    let Some(ver_dir) = bin_dir.parent() else {
        return canonical.to_path_buf();
    };
    let Some(formula_dir) = ver_dir.parent() else {
        return canonical.to_path_buf();
    };
    let Some(formula_name) = formula_dir.file_name() else {
        return canonical.to_path_buf();
    };
    let Some(cellar_dir) = formula_dir.parent() else {
        return canonical.to_path_buf();
    };
    if cellar_dir.file_name().and_then(|s| s.to_str()) != Some("Cellar") {
        return canonical.to_path_buf();
    }
    let Some(prefix) = cellar_dir.parent() else {
        return canonical.to_path_buf();
    };

    for candidate in [
        prefix
            .join("opt")
            .join(formula_name)
            .join("bin")
            .join(bin_name),
        prefix.join("bin").join(bin_name),
    ] {
        if candidate
            .canonicalize()
            .is_ok_and(|resolved| resolved == canonical)
        {
            return candidate;
        }
    }
    canonical.to_path_buf()
}

pub fn install(role: ServiceRole, config: &Path, dry_run: bool, boot: bool) -> Result<()> {
    let platform = Platform::current()?;
    let exe = std::env::current_exe()?;
    let exe = stable_service_exe(&exe.canonicalize().unwrap_or(exe));
    let config = config.canonicalize().map_err(|_| {
        CliError(format!(
            "config {} not found; run `switchgear init` first",
            config.display()
        ))
    })?;
    if platform == Platform::MacOs && boot {
        return install_boot_daemon(role, &exe, &config, dry_run);
    }
    let file = service_file(platform, role)?;
    let (body, session) = match platform {
        Platform::MacOs => {
            let daemon = daemon_file(role);
            if daemon.exists() {
                let r = role.as_str();
                return err(format!(
                    "a boot daemon already runs the {r} from {d}; update it with `switchgear service install --role {r} --boot`, or remove it first with `sudo launchctl bootout system/{label}` and `sudo rm {d}`",
                    d = daemon.display(),
                    label = launchd_label(role),
                ));
            }
            let session = current_mac_session(&uid()?);
            let logs = home()?.join("Library/Logs/switchgear");
            (
                render_launchd_plist(role, &exe, &config, &logs, session),
                session,
            )
        }
        // The session only picks a launchd domain; systemd ignores it.
        Platform::Linux => (render_systemd_unit(role, &exe, &config)?, MacSession::Aqua),
    };
    let commands = install_commands(platform, role, &file, session);
    if dry_run {
        println!("# would write {}", file.display());
        print!("{body}");
        for c in &commands {
            println!("# would run: {}", c.join(" "));
        }
        return Ok(());
    }

    let unchanged = std::fs::read_to_string(&file).is_ok_and(|old| old == body);
    if !unchanged {
        if let Some(dir) = file.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = file.with_extension("tmp");
        std::fs::write(&tmp, &body)?;
        std::fs::rename(&tmp, &file)?;
    }
    match platform {
        Platform::MacOs => {
            std::fs::create_dir_all(home()?.join("Library/Logs/switchgear"))?;
            let id = uid()?;
            let label = launchd_label(role);
            let domain = session.domain(&id);
            let service = format!("{domain}/{label}");
            if unchanged
                && run("launchctl", &["kickstart", "-k", &service])
                    .is_ok_and(|out| out.status.success())
            {
                // Service was already loaded with identical plist; restarted in place.
            } else {
                // Unload any previous instance from both domains: older versions loaded it
                // into user/ as a Background agent, and the session can change.
                for s in [MacSession::Aqua, MacSession::Background] {
                    let _ = run(
                        "launchctl",
                        &["bootout", &format!("{}/{label}", s.domain(&id))],
                    );
                }
                let plist = file.display().to_string();
                let mut last_err = None;
                for attempt in 0..10 {
                    match run_checked("launchctl", &["bootstrap", &domain, &plist]) {
                        Ok(()) => {
                            last_err = None;
                            break;
                        }
                        Err(e) => {
                            last_err = Some(e);
                            if attempt < 9 {
                                std::thread::sleep(std::time::Duration::from_millis(150));
                            }
                        }
                    }
                }
                if let Some(e) = last_err {
                    return Err(e);
                }
            }
            if session == MacSession::Background {
                let r = role.as_str();
                eprintln!(
                    "warning: this account has no GUI login session, so the {r} runs as a Background agent that macOS will not start again after a reboot. To start it at boot, run `switchgear service install --role {r} --boot`"
                );
            }
        }
        Platform::Linux => {
            run_checked("systemctl", &["--user", "daemon-reload"])?;
            let unit = systemd_unit_name(role);
            run_checked("systemctl", &["--user", "enable", &unit])?;
            // Restart (or start) so a changed unit or a new binary takes effect.
            run_checked("systemctl", &["--user", "restart", &unit])?;
            eprintln!(
                "note: to keep it running while logged out, run `loginctl enable-linger $USER` once"
            );
        }
    }
    println!(
        "{} service {} at {}",
        role.as_str(),
        if unchanged { "reloaded" } else { "installed" },
        file.display()
    );
    Ok(())
}

/// The commands the user runs to put a staged boot daemon in place and start it, given
/// which per-user agents and whether a daemon are loaded now.
pub fn boot_daemon_steps(
    role: ServiceRole,
    staged: &Path,
    loaded_agents: &[String],
    daemon_loaded: bool,
) -> Vec<String> {
    let label = launchd_label(role);
    let target = daemon_file(role);
    let target = sh_quote(&target.display().to_string());
    let mut steps = vec![format!(
        "sudo install -m 0644 -o root -g wheel {} {target}",
        sh_quote(&staged.display().to_string())
    )];
    let mut unloaded = false;
    for agent in loaded_agents {
        steps.push(format!("launchctl bootout {agent}"));
        unloaded = true;
    }
    if daemon_loaded {
        steps.push(format!("sudo launchctl bootout system/{label}"));
        unloaded = true;
    }
    if unloaded {
        // launchctl bootout returns asynchronously while the old process shuts down.
        steps.push("sleep 1".into());
    }
    steps.push(format!("sudo launchctl bootstrap system {target}"));
    steps
}

/// `install --boot` on macOS: write a LaunchDaemon that runs as this user, next to the config,
/// and print the sudo commands that install and start it. Removes the LaunchAgent plist so a
/// GUI login can't start a second copy, but leaves the running agent alone: the printed
/// steps unload it just before the daemon starts.
fn install_boot_daemon(role: ServiceRole, exe: &Path, config: &Path, dry_run: bool) -> Result<()> {
    let home = home()?;
    let user = id("-un")?;
    let id = uid()?;
    let label = launchd_label(role);
    let logs = home.join("Library/Logs/switchgear");
    let body = render_launchd_daemon_plist(role, exe, config, &logs, &user, &home);
    // User-owned, and not a folder launchd loads from on its own.
    let staged = config
        .parent()
        .unwrap_or(&home)
        .join(format!("{label}.daemon.plist"));
    let agent = service_file(Platform::MacOs, role)?;
    let loaded_agents: Vec<String> = [MacSession::Aqua, MacSession::Background]
        .iter()
        .map(|s| format!("{}/{label}", s.domain(&id)))
        .filter(|t| launchctl_has(t))
        .collect();
    let daemon_loaded = launchctl_has(&format!("system/{label}"));
    let steps = boot_daemon_steps(role, &staged, &loaded_agents, daemon_loaded);
    let r = role.as_str();
    if dry_run {
        println!("# would write {}", staged.display());
        print!("{body}");
        if agent.exists() {
            println!("# would remove {}", agent.display());
        }
        for s in &steps {
            println!("# then you run: {s}");
        }
        return Ok(());
    }

    std::fs::create_dir_all(&logs)?;
    let tmp = staged.with_extension("tmp");
    std::fs::write(&tmp, &body)?;
    std::fs::rename(&tmp, &staged)?;
    if agent.exists() {
        std::fs::remove_file(&agent)?;
    }
    println!(
        "{r} boot daemon written to {}. switchgear never runs sudo; to install it and start it at every boot, run:",
        staged.display()
    );
    for s in &steps {
        println!("  {s}");
    }
    println!(
        "Then check it with `switchgear service status --role {r}`. After upgrading switchgear, restart it with `sudo launchctl kickstart -k system/{label}`."
    );
    Ok(())
}

pub fn stop(role: ServiceRole, dry_run: bool) -> Result<()> {
    let platform = Platform::current()?;
    match platform {
        Platform::MacOs => {
            let id = uid()?;
            let label = launchd_label(role);
            let targets = [MacSession::Aqua, MacSession::Background]
                .map(|s| format!("{}/{label}", s.domain(&id)));
            if dry_run {
                for t in &targets {
                    println!("# would run: launchctl bootout {t}");
                }
                return Ok(());
            }
            let mut stopped = false;
            for t in &targets {
                stopped |= run("launchctl", &["bootout", t])?.status.success();
            }
            if launchctl_has(&format!("system/{label}")) {
                println!(
                    "the {r} boot daemon is running and needs root to stop: `sudo launchctl bootout system/{label}` (it starts again at boot unless you also `sudo rm {d}`)",
                    r = role.as_str(),
                    d = daemon_file(role).display(),
                );
                return Ok(());
            }
            if !stopped {
                println!("{} service was not running", role.as_str());
                return Ok(());
            }
        }
        Platform::Linux => {
            let unit = systemd_unit_name(role);
            if dry_run {
                println!("# would run: systemctl --user stop {unit}");
                return Ok(());
            }
            run_checked("systemctl", &["--user", "stop", &unit])?;
        }
    }
    println!(
        "{} service stopped (credentials untouched; `switchgear service install` starts it again)",
        role.as_str()
    );
    Ok(())
}

/// `(file, installed, running)` for the role's service. On macOS a boot daemon, if there
/// is one, counts as the installed service.
pub fn status(role: ServiceRole) -> Result<(PathBuf, bool, bool)> {
    let platform = Platform::current()?;
    let mut file = service_file(platform, role)?;
    let running = match platform {
        Platform::MacOs => {
            let daemon = daemon_file(role);
            if daemon.exists() {
                file = daemon;
            }
            let id = uid()?;
            let label = launchd_label(role);
            launchctl_has(&format!("gui/{id}/{label}"))
                || launchctl_has(&format!("user/{id}/{label}"))
                || launchctl_has(&format!("system/{label}"))
        }
        Platform::Linux => run(
            "systemctl",
            &["--user", "is-active", "--quiet", &systemd_unit_name(role)],
        )
        .is_ok_and(|o| o.status.success()),
    };
    let installed = file.exists();
    Ok((file, installed, running))
}

/// macOS only: whether the installed service starts again after a reboot, with a reason
/// (and the fix when it won't). `None` off macOS or when no service is installed.
pub fn survives_reboot(role: ServiceRole) -> Result<Option<(bool, String)>> {
    if Platform::current()? != Platform::MacOs {
        return Ok(None);
    }
    let daemon = daemon_file(role);
    if daemon.exists() {
        return Ok(Some((
            true,
            format!("boot LaunchDaemon {}", daemon.display()),
        )));
    }
    let agent = service_file(Platform::MacOs, role)?;
    let Ok(body) = std::fs::read_to_string(&agent) else {
        return Ok(None);
    };
    Ok(Some(agent_survives_reboot(
        role,
        &body,
        current_mac_session(&uid()?),
    )))
}

/// [`survives_reboot`] for a LaunchAgent plist, given this account's current session.
fn agent_survives_reboot(role: ServiceRole, plist: &str, session: MacSession) -> (bool, String) {
    if !plist.contains("<key>LimitLoadToSessionType</key>") {
        return (true, "LaunchAgent; macOS starts it at login".into());
    }
    let r = role.as_str();
    let fix = match session {
        MacSession::Aqua => format!(
            "run `switchgear service install --role {r}` to start it at login, or add `--boot` to start it at boot"
        ),
        MacSession::Background => {
            format!("run `switchgear service install --role {r} --boot` to start it at boot")
        }
    };
    (
        false,
        format!("Background LaunchAgent: macOS won't start it after a reboot; {fix}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plist_is_well_formed_and_escaped() {
        let plist = render_launchd_plist(
            ServiceRole::Hub,
            Path::new("/opt/switchgear/bin/switchgear"),
            Path::new("/Users/test user/.config/switchgear/a&b.toml"),
            Path::new("/Users/test user/Library/Logs/switchgear"),
            MacSession::Aqua,
        );
        assert!(plist.starts_with("<?xml"));
        assert!(plist.contains("<string>dev.switchgear.hub</string>"));
        assert!(plist.contains("<string>/opt/switchgear/bin/switchgear</string>"));
        assert!(plist.contains("    <string>hub</string>\n    <string>--config</string>"));
        assert!(plist.contains("a&amp;b.toml"));
        assert!(!plist.contains("a&b"));
        // Aqua is launchd's default session type: the only one macOS loads at login.
        assert!(!plist.contains("LimitLoadToSessionType"));
        assert!(plist.contains("<key>KeepAlive</key>\n  <true/>"));
        assert!(plist.contains("Logs/switchgear/hub.log"));
        assert!(!plist.contains("sudo"));
        assert_eq!(
            plist.matches("<dict>").count(),
            plist.matches("</dict>").count()
        );
        // Deterministic: rendering twice gives the same bytes (idempotent install).
        assert_eq!(
            plist,
            render_launchd_plist(
                ServiceRole::Hub,
                Path::new("/opt/switchgear/bin/switchgear"),
                Path::new("/Users/test user/.config/switchgear/a&b.toml"),
                Path::new("/Users/test user/Library/Logs/switchgear"),
                MacSession::Aqua,
            )
        );
        let background = render_launchd_plist(
            ServiceRole::Edge,
            Path::new("/opt/switchgear/bin/switchgear"),
            Path::new("/Users/test/.config/switchgear/config.toml"),
            Path::new("/Users/test/Library/Logs/switchgear"),
            MacSession::Background,
        );
        assert!(background.contains(
            "  </array>\n  <key>LimitLoadToSessionType</key>\n  <string>Background</string>\n  <key>RunAtLoad</key>"
        ));
    }

    #[test]
    fn daemon_plist_runs_as_the_user_with_home() {
        let plist = render_launchd_daemon_plist(
            ServiceRole::Hub,
            Path::new("/opt/homebrew/opt/switchgear/bin/switchgear"),
            Path::new("/Users/a&b/.config/switchgear/config.toml"),
            Path::new("/Users/a&b/Library/Logs/switchgear"),
            "a&b",
            Path::new("/Users/a&b"),
        );
        assert!(plist.contains("<string>dev.switchgear.hub</string>"));
        assert!(plist.contains("<key>UserName</key>\n  <string>a&amp;b</string>"));
        assert!(plist.contains("<key>HOME</key>\n    <string>/Users/a&amp;b</string>"));
        assert!(plist.contains("<key>USER</key>\n    <string>a&amp;b</string>"));
        assert!(plist.contains(
            "<key>PATH</key>\n    <string>/Users/a&amp;b/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>"
        ));
        assert!(plist.contains("<string>/Users/a&amp;b/.config/switchgear/config.toml</string>"));
        assert!(plist.contains("<key>KeepAlive</key>\n  <true/>"));
        assert!(plist.contains("Logs/switchgear/hub.log"));
        assert!(!plist.contains("LimitLoadToSessionType"));
        assert!(!plist.contains("root"));
        assert!(!plist.contains("a&b"));
        assert_eq!(
            plist.matches("<dict>").count(),
            plist.matches("</dict>").count()
        );
    }

    #[test]
    fn sh_quote_leaves_plain_paths_and_quotes_the_rest() {
        assert_eq!(
            sh_quote("/Users/me/.config/x.plist"),
            "/Users/me/.config/x.plist"
        );
        assert_eq!(sh_quote("/Users/me/My Files/x"), "'/Users/me/My Files/x'");
        assert_eq!(sh_quote("it's"), r"'it'\''s'");
        assert_eq!(sh_quote("$(rm -rf ~)"), "'$(rm -rf ~)'");
        assert_eq!(sh_quote(""), "''");
    }

    #[test]
    fn boot_daemon_steps_unload_what_is_loaded_then_bootstrap() {
        let staged = Path::new("/Users/me/.config/switchgear/dev.switchgear.edge.daemon.plist");
        let fresh = boot_daemon_steps(ServiceRole::Edge, staged, &[], false);
        assert_eq!(
            fresh,
            [
                "sudo install -m 0644 -o root -g wheel /Users/me/.config/switchgear/dev.switchgear.edge.daemon.plist /Library/LaunchDaemons/dev.switchgear.edge.plist",
                "sudo launchctl bootstrap system /Library/LaunchDaemons/dev.switchgear.edge.plist",
            ]
        );
        let upgrade = boot_daemon_steps(
            ServiceRole::Edge,
            staged,
            &["gui/501/dev.switchgear.edge".into()],
            true,
        );
        assert_eq!(upgrade[1], "launchctl bootout gui/501/dev.switchgear.edge");
        assert_eq!(
            upgrade[2],
            "sudo launchctl bootout system/dev.switchgear.edge"
        );
        assert_eq!(upgrade[3], "sleep 1");
        assert!(upgrade[4].starts_with("sudo launchctl bootstrap system "));
        // The agent is unloaded with the user's own launchctl, never with sudo.
        assert!(!upgrade[1].starts_with("sudo"));
    }

    #[test]
    fn background_agents_are_flagged_as_not_surviving_reboot() {
        let exe = Path::new("/opt/switchgear/bin/switchgear");
        let cfg = Path::new("/Users/t/.config/switchgear/config.toml");
        let logs = Path::new("/Users/t/Library/Logs/switchgear");
        let aqua = render_launchd_plist(ServiceRole::Edge, exe, cfg, logs, MacSession::Aqua);
        let bg = render_launchd_plist(ServiceRole::Edge, exe, cfg, logs, MacSession::Background);
        assert!(agent_survives_reboot(ServiceRole::Edge, &aqua, MacSession::Aqua).0);
        let (ok, why) = agent_survives_reboot(ServiceRole::Edge, &bg, MacSession::Aqua);
        assert!(!ok);
        assert!(
            why.contains("`switchgear service install --role edge`"),
            "{why}"
        );
        let (ok, why) = agent_survives_reboot(ServiceRole::Hub, &bg, MacSession::Background);
        assert!(!ok);
        assert!(
            why.contains("`switchgear service install --role hub --boot`"),
            "{why}"
        );
    }

    #[test]
    fn systemd_unit_quotes_paths() {
        let unit = render_systemd_unit(
            ServiceRole::Edge,
            Path::new("/home/test/.local/bin/switchgear"),
            Path::new("/home/test/my config/100%.toml"),
        )
        .unwrap();
        assert!(unit.contains("Description=switchgear edge"));
        assert!(unit.contains(
            "ExecStart=\"/home/test/.local/bin/switchgear\" edge --config \"/home/test/my config/100%%.toml\""
        ));
        assert!(unit.contains("WantedBy=default.target"));
        assert!(unit.contains("Restart=on-failure"));
        assert!(!unit.contains("User="));
        assert!(!unit.contains("sudo"));
    }

    #[test]
    fn systemd_unit_keeps_dollar_literal() {
        let unit = render_systemd_unit(
            ServiceRole::Hub,
            Path::new("/home/test/bin/switchgear"),
            Path::new("/home/test/${HOME}/$cfg.toml"),
        )
        .unwrap();
        // `$$` is systemd's literal `$`: neither `${HOME}` nor `$cfg` is expanded.
        assert!(
            unit.contains("--config \"/home/test/$${HOME}/$$cfg.toml\""),
            "{unit}"
        );
        assert!(!unit.contains("\"/home/test/${HOME}"));
    }

    #[test]
    fn systemd_unit_rejects_control_characters() {
        for bad in [
            "/home/test/a\nExecStartPre=/bin/false",
            "/home/test/a\rb",
            "/home/test/a\0b",
            "/home/test/a\tb",
            "/home/test/a\u{7f}b",
        ] {
            let e = render_systemd_unit(
                ServiceRole::Hub,
                Path::new("/home/test/bin/switchgear"),
                Path::new(bad),
            )
            .unwrap_err();
            assert!(e.0.contains("control character"), "{bad:?}: {e}");
            assert!(
                render_systemd_unit(
                    ServiceRole::Edge,
                    Path::new(bad),
                    Path::new("/home/test/c.toml"),
                )
                .is_err()
            );
        }
    }

    #[test]
    fn service_paths_and_commands() {
        assert_eq!(launchd_label(ServiceRole::Edge), "dev.switchgear.edge");
        assert_eq!(
            systemd_unit_name(ServiceRole::Hub),
            "switchgear-hub.service"
        );
        let mac = service_file(Platform::MacOs, ServiceRole::Hub).unwrap();
        assert!(mac.ends_with("Library/LaunchAgents/dev.switchgear.hub.plist"));
        let linux = service_file(Platform::Linux, ServiceRole::Edge).unwrap();
        assert!(linux.ends_with(".config/systemd/user/switchgear-edge.service"));
        let cmds = install_commands(Platform::Linux, ServiceRole::Hub, &linux, MacSession::Aqua);
        assert!(
            cmds.iter()
                .all(|c| c[0] != "sudo" && c.contains(&"--user".to_string()))
        );
        let cmds = install_commands(Platform::MacOs, ServiceRole::Hub, &mac, MacSession::Aqua);
        assert_eq!(cmds[1][1], "bootstrap");
        assert_eq!(cmds[1][2], "gui/$UID");
        let cmds = install_commands(
            Platform::MacOs,
            ServiceRole::Hub,
            &mac,
            MacSession::Background,
        );
        assert_eq!(cmds[0][2], "user/$UID/dev.switchgear.hub");
        assert_eq!(cmds[1][2], "user/$UID");
    }

    #[cfg(unix)]
    #[test]
    fn stable_service_exe_prefers_homebrew_opt_symlink_over_versioned_cellar() {
        use std::os::unix::fs::symlink;
        let prefix =
            std::env::temp_dir().join(format!("switchgear-svc-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&prefix);
        let cellar_bin = prefix.join("Cellar/switchgear/0.2.2/bin");
        let opt_dir = prefix.join("opt");
        std::fs::create_dir_all(&cellar_bin).unwrap();
        std::fs::create_dir_all(&opt_dir).unwrap();
        let real_exe = cellar_bin.join("switchgear");
        std::fs::write(&real_exe, b"bin").unwrap();
        symlink(
            prefix.join("Cellar/switchgear/0.2.2"),
            opt_dir.join("switchgear"),
        )
        .unwrap();

        let canonical = real_exe.canonicalize().unwrap();
        let resolved = stable_service_exe(&canonical);
        let expected = prefix
            .canonicalize()
            .unwrap()
            .join("opt/switchgear/bin/switchgear");
        let _ = std::fs::remove_dir_all(&prefix);
        assert_eq!(resolved, expected);
    }
}

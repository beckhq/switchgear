//! `switchgear service install|stop|status`: per-user LaunchAgent (macOS) or systemd user
//! unit (Linux). Never uses sudo.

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

pub fn launchd_label(role: ServiceRole) -> String {
    format!("dev.switchgear.{}", role.as_str())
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

/// LaunchAgent plist running `exe <role> --config <config>`, restarted if it exits.
pub fn render_launchd_plist(
    role: ServiceRole,
    exe: &Path,
    config: &Path,
    log_dir: &Path,
) -> String {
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
    let log = log_dir.join(format!("{}.log", role.as_str()));
    let log = xml_escape(&log.display().to_string());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
{args_xml}  </array>
  <key>LimitLoadToSessionType</key>
  <string>Background</string>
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

fn uid() -> Result<String> {
    let out = Command::new("id").arg("-u").output()?;
    if !out.status.success() {
        return err("`id -u` failed");
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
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
pub fn install_commands(platform: Platform, role: ServiceRole, file: &Path) -> Vec<Vec<String>> {
    match platform {
        Platform::MacOs => {
            let domain = "user/$UID".to_string();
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

pub fn install(role: ServiceRole, config: &Path, dry_run: bool) -> Result<()> {
    let platform = Platform::current()?;
    let exe = std::env::current_exe()?;
    let exe = stable_service_exe(&exe.canonicalize().unwrap_or(exe));
    let config = config.canonicalize().map_err(|_| {
        CliError(format!(
            "config {} not found; run `switchgear init` first",
            config.display()
        ))
    })?;
    let file = service_file(platform, role)?;
    let body = match platform {
        Platform::MacOs => {
            let logs = home()?.join("Library/Logs/switchgear");
            render_launchd_plist(role, &exe, &config, &logs)
        }
        Platform::Linux => render_systemd_unit(role, &exe, &config)?,
    };
    let commands = install_commands(platform, role, &file);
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
            let domain = format!("user/{id}");
            let service = format!("{domain}/{label}");
            let legacy_gui_service = format!("gui/{id}/{label}");
            if unchanged
                && run("launchctl", &["kickstart", "-k", &service])
                    .is_ok_and(|out| out.status.success())
            {
                // Service was already loaded with identical plist; restarted in place.
            } else {
                // Unload any previous instance from both user/ and legacy gui/ domains.
                let _ = run("launchctl", &["bootout", &legacy_gui_service]);
                let _ = run("launchctl", &["bootout", &service]);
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

pub fn stop(role: ServiceRole, dry_run: bool) -> Result<()> {
    let platform = Platform::current()?;
    match platform {
        Platform::MacOs => {
            let id = uid()?;
            let label = launchd_label(role);
            let target = format!("user/{id}/{label}");
            let legacy_target = format!("gui/{id}/{label}");
            if dry_run {
                println!("# would run: launchctl bootout {target}");
                return Ok(());
            }
            let out_user = run("launchctl", &["bootout", &target])?;
            let out_gui = run("launchctl", &["bootout", &legacy_target])?;
            if !out_user.status.success() && !out_gui.status.success() {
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

/// `(installed, running)` for the role's service.
pub fn status(role: ServiceRole) -> Result<(PathBuf, bool, bool)> {
    let platform = Platform::current()?;
    let file = service_file(platform, role)?;
    let installed = file.exists();
    let running = match platform {
        Platform::MacOs => {
            let id = uid()?;
            let label = launchd_label(role);
            run("launchctl", &["print", &format!("user/{id}/{label}")])
                .is_ok_and(|o| o.status.success())
                || run("launchctl", &["print", &format!("gui/{id}/{label}")])
                    .is_ok_and(|o| o.status.success())
        }
        Platform::Linux => run(
            "systemctl",
            &["--user", "is-active", "--quiet", &systemd_unit_name(role)],
        )
        .is_ok_and(|o| o.status.success()),
    };
    Ok((file, installed, running))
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
        );
        assert!(plist.starts_with("<?xml"));
        assert!(plist.contains("<string>dev.switchgear.hub</string>"));
        assert!(plist.contains("<string>/opt/switchgear/bin/switchgear</string>"));
        assert!(plist.contains("    <string>hub</string>\n    <string>--config</string>"));
        assert!(plist.contains("a&amp;b.toml"));
        assert!(!plist.contains("a&b"));
        assert!(plist.contains("<key>LimitLoadToSessionType</key>\n  <string>Background</string>"));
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
            )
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
        let cmds = install_commands(Platform::Linux, ServiceRole::Hub, &linux);
        assert!(
            cmds.iter()
                .all(|c| c[0] != "sudo" && c.contains(&"--user".to_string()))
        );
        let cmds = install_commands(Platform::MacOs, ServiceRole::Hub, &mac);
        assert_eq!(cmds[1][1], "bootstrap");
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

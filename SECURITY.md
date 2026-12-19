# Security Policy

## Security Model & Invariants

Switchgear holds sensitive upstream provider credentials, client access keys, and cluster replication keys on hub hosts. Its design enforces defense-in-depth across memory, disk, network, and routing boundaries:

1. **Secret Redaction & Zeroization:** All API keys, OAuth access/refresh tokens, client access keys, management keys, and cluster PSKs are wrapped in `switchgear_core::SecretString` (redacted in `Debug`, `Display`, tracing logs, HTTP responses, status JSON, and error strings) and zeroized on drop.
2. **Private Atomic Storage:** Every secret-bearing file on disk is written atomically (`write temp → fsync → rename`) with mode `0600` inside `0700` state directories.
3. **Authenticated Encryption & Domain-Separated Keys:** `state.enc` and peer replication snapshots are encrypted with `ChaCha20-Poly1305` using random 96-bit nonces and non-empty AAD binding. Encryption keys and cluster authentication tokens are derived separately via `HKDF-SHA256` with distinct domain-separation `info` labels.
4. **Constant-Time Authentication:** All bearer, client, management, and cluster authentication tokens are verified with `subtle::ConstantTimeEq`.
5. **Header Scrubbing & Credential Isolation:**
   - Proxy handlers strip caller authorization headers (`authorization`, `x-api-key`) and hop-by-hop headers before forwarding upstream.
   - `edge` nodes hold only their own scoped client key — zero provider credentials live on leaf machines.
   - Scoped client keys (`--allow-tags`, `--allow-accounts`) are enforced server-side before overrides and session affinity, failing closed with `503`.
6. **Zero-`sudo` Services & Private Exposure:**
   - `switchgear service install` installs strictly unprivileged per-user services (`LaunchAgent` on macOS, `systemd --user` on Linux).
   - `switchgear service install --boot` (macOS, for accounts with no GUI login) never runs `sudo` itself: it writes a LaunchDaemon plist that runs as the invoking user (`UserName`, never root) and prints the `sudo install` / `sudo launchctl bootstrap` commands for the user to review and run.
   - Transparent Pass-Through Mode (`switchgear hub --passthrough`) is strictly loopback-restricted (`127.0.0.1` / `::1`).
   - For multi-machine deployments, bind Switchgear locally to `127.0.0.1:8317` and expose privately over Tailscale Serve (`tailscale serve`) or a private VPN/LAN. **Never** expose a hub to the public internet (e.g., via `tailscale funnel`).
7. **Zero-CDN Embedded Console:** The web console (`web/dist/`) is embedded inside the Rust binary with self-hosted fonts, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and zero third-party scripts or CDNs.

## Reporting a Vulnerability

If you discover a security vulnerability, credential leak, auth bypass, or HA fencing bug in Switchgear:

1. **Do not** open a public GitHub issue with exploit details.
2. Report it privately using GitHub Security Advisories on [`beckhq/switchgear`](https://github.com/beckhq/switchgear/security/advisories/new).
3. Include reproduction steps, affected crate/endpoint, OS/architecture, and `switchgear --version`.

We aim to acknowledge reports within 48 hours and publish coordinated fixes promptly.

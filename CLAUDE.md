# CLAUDE.md

See [AGENTS.md](AGENTS.md) for all project rules, crate boundaries, security invariants, and git commit policies.

Key reminders when working in this repository:
- Commit purely as the configured git author (`Roger Neel`). **Never** include `Co-Authored-By` or AI attribution trailers.
- Never commit personal hostnames, emails, tailnet domains, or credentials. Keep private notes in `.internal/` (gitignored).
- Run `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings` before finishing any task.

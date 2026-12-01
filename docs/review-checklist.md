# Switchgear Review Checklist

Read this before writing or reviewing any increment in `switchgear`.

## 1. Secrets & Auth (S1 if breached)
- Are all OAuth access tokens, refresh tokens, API keys, client keys, management keys, and cluster PSKs wrapped in `SecretString`?
- Can any secret reach logs (`tracing`), `Debug`/`Display` output, HTTP error bodies, CLI output, or `/v0/management/auth-files`?
- Are all bearer/client/management/cluster keys compared in constant time (`subtle::ConstantTimeEq`)?
- Are all secret-bearing files written atomically (`write → fsync → rename`) with mode `0600` inside `0700` directories?
- Is AEAD (`ChaCha20-Poly1305`) bound with non-empty AAD (`generation`, `seq`, `hub_id`) and fresh 96-bit random nonces?

## 2. Proxy, Streaming & Overage Guard
- Are client proxy auth headers (`authorization`, `x-api-key`) and hop-by-hop headers stripped before forwarding upstream?
- Are `400`/`404`/`422` client payload errors passed straight back to the caller WITHOUT triggering pointless failover retries?
- Do pre-stream `429`/`529`/`502`/`503`/`504`/`401` errors fail over cleanly before response bytes reach the caller?
- Does the SSE pass-through stream chunks without buffering the whole response?
- Does `allow_overage = false` block accounts at/above `overage_guard_threshold` even when upstream reports `Overage-Status: allowed`?

## 3. Cluster Failover & Races
- Can a Standby hub ever refresh an OAuth token while Primary is active? (Must be impossible.)
- On Primary crash → Standby promote (`gen+1`) → old Primary rejoin, does `reconcile` guarantee the newer `(generation, seq)` token wins and is never overwritten by the stale token?
- Are all retries, heartbeats, health probes, and event buffers strictly bounded?

## 4. Web Console & Untrusted Inputs
- Is every account label, error message, model ID, and routing rationale escaped (DOM `textContent` / safe creation — zero unescaped `innerHTML` XSS)?
- Does the UI handle `401 Unauthorized`, empty pools, offline hubs, and in-flight poll races cleanly?
- Does `web/dist/` load with zero external CDNs or Node build steps?

## 5. Tests & OSS Hygiene
- Do tests run 100% offline with deterministic clocks/mock servers and fail if the guarded invariant is broken?
- Zero personal hostnames, real emails, tailnet domains, or AI commit trailers anywhere in the diff?

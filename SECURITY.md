# Security Policy

hookyard is a **local** webhook inspector. The catch URL `/b/{bin}` is intentionally unauthenticated so vendors can POST. The UI and `/api/*` can be locked with `--token`.

## Safe defaults

- Bind: `127.0.0.1`
- Without `--token`, the UI, `/api`, and `/ws` only accept a local `Host` (localhost, a single-label or private-use name, or an IP literal) or an explicitly trusted `--allow-host` hostname. A DNS-rebinding page keeps its own hostname in `Host`, so it cannot read captured webhooks.
- Unsafe `/api` requests (not GET, HEAD, or OPTIONS) are also refused with `403` when a browser `Origin` does not match `Host` (or `X-Forwarded-Host` behind a proxy). CORS only hides the response, so this is what stops a form or beacon POST from a random web page from creating bins, importing an archive, or triggering a replay. Non-browser clients send no `Origin`; catch URLs are unaffected.
- Every non-static response is `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, and `X-Frame-Options: DENY`: a captured payload is not cached, a `?token=` URL does not leak through `Referer`, and the UI cannot be framed and clickjacked.
- The live WebSocket feed accepts only a browser `Origin` matching `Host` (or `X-Forwarded-Host`); clients without an `Origin` header still connect. The access log redacts `?token=` values, so the UI secret is not written to the terminal or a log file.
- Replay: loopback + RFC1918 only, after **DNS resolution**. `172.16/12` is private; `172.32/8` is not. Link-local and cloud metadata IPs stay blocked even with `--allow-remote-replay`. Every redirect target is re-validated with the same checks before it is followed.
- Discord Interactions PING (`type: 1`) is ACKed only when a Discord public key is configured **and** Ed25519 verifies.
- `hookyard mcp` is stdio-only and refuses non-loopback `HOOKYARD_URL` values. It is read-only by default and redacts `Authorization`, `Cookie`, and API-key headers. `replay_request` is registered only when `HOOKYARD_MCP_ALLOW_REPLAY=1`; it still goes through the replay SSRF checks.
- Files: the data file and exported archives are created owner-only (`0600`) through a unique temporary file and an atomic replace, regardless of the process umask. They still contain captured secrets, so keep the directory private too.

## Dangerous combinations

`--host 0.0.0.0` without `--token` means anyone on the network can read captured payloads (often live HMAC secrets) and trigger replay.

Docker Compose publishes `127.0.0.1:4242` on purpose. Do not change that to `0.0.0.0` on a VPS.

## Reporting

Open a private advisory on [KodYazicam/hookyard](https://github.com/KodYazicam/hookyard/security/advisories/new).

<p align="center">
  <img src="assets/banner.svg" alt="hookyard" width="100%">
</p>

<p align="center">
  <strong>Local webhook inspector.</strong><br/>
  Catch GitHub, Stripe, Slack, and Discord callbacks. Inspect, verify signatures, replay — without turning your laptop into an SSRF gadget.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-%3E%3D3.10-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white" alt="FastAPI">
  <img src="https://img.shields.io/badge/license-Apache--2.0-2ea44f?style=flat-square" alt="License">
  <img src="https://img.shields.io/badge/author-KodYazicam-0D0D0D?style=flat-square" alt="Author">
</p>

---

ngrok shows you a tunnel. hookyard shows you the **payload**.

```bash
git clone https://github.com/KodYazicam/hookyard.git
cd hookyard
python -m venv .venv && source .venv/bin/activate
pip install -e .
hookyard --port 4242
# POST http://127.0.0.1:4242/b/demo
```

Open http://127.0.0.1:4242 — the UI lists every request, pretty-prints JSON, shows HMAC results, and can replay the same headers+body at your local API.

Catch URLs (`/b/{bin}`) stay public so vendors can POST. The UI and `/api/*` can be locked with `--token`.

## Table of contents

- [Requirements](#requirements)
- [Install](#install)
- [Quick start](#quick-start)
- [Bins and URLs](#bins-and-urls)
- [Retention policy](#retention-policy)
- [Pin bins](#pin-bins)
- [Remove bins](#remove-bins)
- [Prune stored bins](#prune-stored-bins)
- [Portable bin archives](#portable-bin-archives)
- [Static HTML share snapshots](#static-html-share-snapshots)
- [Token auth](#token-auth)
- [Expose it to the internet](#expose-it-to-the-internet)
- [Signature verification](#signature-verification)
- [Replay (SSRF-safe)](#replay-ssrf-safe)
- [OpenAPI replay targets](#openapi-replay-targets)
- [Signed replay presets](#signed-replay-presets)
- [Request diffing](#request-diffing)
- [Copy as cURL](#copy-as-curl)
- [Discord Interactions](#discord-interactions)
- [MCP server for AI agents](#mcp-server-for-ai-agents)
- [CLI](#cli)
- [kodyaz umbrella CLI](#kodyaz-umbrella-cli)
- [HTTP API](#http-api)
- [Library](#library)
- [Security](#security)
- [Troubleshooting](#troubleshooting)
- [FAQ](#faq)
- [License](#license)

## Requirements

- Python **3.10+**
- Optional: [PyNaCl](https://pypi.org/project/PyNaCl/) for Discord Ed25519 (`pip install -e ".[discord]"`)
- Optional: [MCP Python SDK](https://pypi.org/project/mcp/) for the agent server (`pip install -e ".[mcp]"`)
- Optional: [PyYAML](https://pypi.org/project/PyYAML/) for YAML OpenAPI specs (`pip install -e ".[yaml]"`)
- Optional: Cloudflare Tunnel / ngrok if a vendor must reach your machine

## Install

Not on PyPI. Clone and install editable:

```bash
git clone https://github.com/KodYazicam/hookyard.git
cd hookyard
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
hookyard --help
```

With the optional MCP server:

```bash
pip install -e ".[mcp]"
```

## Quick start

```bash
hookyard --port 4242
# persist across restarts:
hookyard --port 4242 --data-file ./hookyard.json
# lock the UI if anyone else can reach the port:
hookyard --port 4242 --token "$HOOKYARD_TOKEN"
```

Then:

1. Browser: http://127.0.0.1:4242 (add `?token=…` if you set `--token`)
2. Bin name in the header (default `demo`) → **Open bin**
3. Point a webhook at `http://127.0.0.1:4242/b/demo` (or `/b/demo/stripe`, any subpath)
4. Send a test event. It appears live (WebSocket). Click a row for headers + pretty JSON.
5. Replay to `http://127.0.0.1:3000/webhook` (localhost / RFC1918 only by default)

Bodies larger than 1 MB are rejected (`413`). API request bodies (JSON import and replay payloads) are capped at 16 MB and answered `413` past it, so one request cannot exhaust the inspector's memory. Bin ids must match `[A-Za-z0-9._-]{1,64}` and cannot be `.` or `..` (a client removes those dot segments from the URL).

## Bins and URLs

| URL | Purpose | Auth |
| --- | --- | --- |
| `GET /` | UI | `--token` if set |
| `ANY /b/{bin}` | Catch root of a bin | **none** (vendors POST here) |
| `ANY /b/{bin}/{path}` | Catch with extra path (kept on the record) | none |
| `GET /health` | `{ "status": "ok", "name": "hookyard" }` | none |
| `/api/*` and `/ws` | Inspector API | `--token` if set |

Methods: GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS. Bodies are stored as UTF-8 (replacement on binary).

Store is **in-memory**, cap 500 requests per bin, unless you pass `--data-file`. Restarting the process clears history when you use memory.

## Retention policy

By default, bins are kept forever; only the per-bin 500-request cap applies. For a long-running inspector, bound the data file:

```bash
hookyard --data-file ./hookyard.json --max-bins 20
hookyard --data-file ./hookyard.json --max-age-days 7
hookyard --data-file ./hookyard.json --max-bins 20 --max-age-days 7
```

- `--max-bins N` / `HOOKYARD_MAX_BINS` keeps the N most recently active
  bins. Bin age is its newest captured request; empty bins are removed before
  bins with data.
- `--max-age-days N` / `HOOKYARD_MAX_AGE_DAYS` removes bins whose newest
  request is older than N days. Empty bins have no age timestamp and are left
  alone.
- Cleanup runs when the data file is opened and after each capture. The file is
  rewritten once through the existing temporary-file + atomic-replace path, so
  pruning never leaves partial JSON.
- Pinned bins are never removed, by count or by age (see [Pin bins](#pin-bins)).
  They still count toward `--max-bins`, so pinning can leave fewer slots for
  the rest; if every bin is pinned, nothing is removed. A capture is never
  pruned by its own arrival: when pinned bins fill the cap, the new bin is
  kept and the cap is applied again on the next capture (or at startup).
- Both options are off by default. Zero, negative, and non-numeric values fail
  at startup.
- The inspector, `hookyard prune`, and the MCP `prune_bins` tool share these
  settings. Archive export/import do not prune as a side effect.

## Pin bins

Mark a bin as pinned when retention must not delete it:

```bash
# offline, against a data file:
hookyard pin demo --data-file ./hookyard.json
hookyard pin demo --unpin --data-file ./hookyard.json
```

- The UI has a **Pin/Pinned** toggle for the open bin.
- `GET /api/bins` returns `{"bins": [...], "pinned": [...]}`;
  `PUT /api/bins/{id}/pin` with `{"pinned": true|false}` toggles one bin
  (an empty body pins; an unknown bin is `404`).
- MCP clients can call `pin_bin` with `bin_id` and `pinned`.
- Pins live in the data file as a top-level `"pinned"` array next to `"bins"`.
  A data file without it loads with no pins. A malformed `"pinned"` value is
  reported as an error instead of being silently dropped.
- Pins are local protection, not bin content: portable archives do not carry
  them. Clearing a bin's requests keeps its pin; removing the bin drops it.
- `hookyard prune` prints pinned bins that were kept.

## Remove bins

Clearing a bin keeps it (and its pin). To delete the bin itself:

```bash
hookyard purge demo --data-file ./hookyard.json
# or through the running inspector:
curl -X DELETE -H "Authorization: Bearer $HOOKYARD_TOKEN" \
  "http://127.0.0.1:4242/api/bins/demo?purge=true"
```

The UI **Remove** button and the MCP `purge_bin` tool use the same endpoint.
Removing one bin never touches other bins. Plain `DELETE /api/bins/{id}`
without `?purge=true` keeps the documented clear behaviour.

## Prune stored bins

Apply retention to an existing data file without starting the inspector:

```bash
hookyard prune --data-file ./hookyard.json --dry-run
hookyard prune --data-file ./hookyard.json
```

`prune` reads `HOOKYARD_MAX_BINS` and `HOOKYARD_MAX_AGE_DAYS` (or `--max-bins` /
`--max-age-days`). `--dry-run` prints the bins that would be removed and does
not write the file or create missing paths. A real run rewrites the file once
through the atomic replace path and prints the removed count and bin ids. If
neither limit is set, it removes nothing. MCP clients can call `prune_bins`
with `dry_run: true` for the same preview.

## Portable bin archives

`--data-file` keeps every bin in one JSON file. To move a single bin (for a bug report, a teammate, or another machine), export it as a versioned archive and import it elsewhere:

```bash
hookyard export demo -o demo.json --data-file ./hookyard.json
hookyard import demo.json --data-file ./other.json
```

- Archives carry `"version": 1`. Import validates the whole document before writing anything: invalid JSON, missing fields, duplicate request ids, invalid bin ids, and unsupported versions leave the data file untouched.
- Both commands need `--data-file` or `HOOKYARD_DATA_FILE`.
- Import refuses to overwrite an existing bin. Pass `--rename` to import under the next free name (for example `demo-2`); the original bin stays intact.
- Import also refuses an archive with more requests than a bin keeps (500), instead of silently dropping records past the cap.
- Import does not apply retention as a side effect: the next capture, `hookyard prune`, or data-file open enforces `--max-bins` / `--max-age-days`.
- Export writes through a temporary file and replaces the target atomically, so a failed export leaves no partial archive. The archive is owner-only (`0600`), like the data file.
- Archives contain captured headers and bodies, which may include live secrets. Handle them like the data file.
- Import also accepts a share snapshot (`.html`): the archive embedded in it is read back, see below.
- The running inspector exposes the same documents: `GET /api/bins/{id}/export` returns one archive and `POST /api/bins/import` (with `?rename=true` for a name conflict) inserts it. The UI's **Export** and **Import** buttons use them, so a bin can be moved without touching the data file, even from an in-memory store.

## Static HTML share snapshots

Turn a bin into one self-contained HTML file you can attach to a ticket or send to a teammate. It opens from disk: no server, no JavaScript, and no external assets.

```bash
hookyard share demo -o demo.html --data-file ./hookyard.json
hookyard share demo -o demo.html --include-sensitive  # keep credential headers
hookyard share demo -o demo.html --limit 20           # newest 20 requests only
```

- Credential headers (`Authorization`, `Cookie`, API keys) are redacted by default. Bodies and query strings are shown as captured and can still contain secrets, so treat the file like the data file.
- Every captured value is HTML-escaped, JSON bodies are pretty-printed for reading, and the document is written atomically with owner-only permissions.
- The running inspector serves the same document from `GET /api/bins/{id}/share` (`redact=false` keeps sensitive headers, `limit=N` shares only the newest N). The UI's **Share** button downloads it.
- The snapshot embeds the same versioned archive as `hookyard export`, redacted exactly like the page (so a default snapshot never hides a credential that its embedded copy still has). One file reads in a browser and loads back into an inspector: `hookyard import demo.html --data-file ./hookyard.json`, or pick the `.html` in the UI's **Import** dialog. A body containing `</script>` cannot end the data block: every `<` is stored as `\u003c`.
- `share` needs `--data-file` or `HOOKYARD_DATA_FILE`, like `export`.

## Token auth

```bash
hookyard --token super-secret
# UI: http://127.0.0.1:4242/?token=super-secret
# API: Authorization: Bearer super-secret
```

The catch URL stays open. That is the point of a webhook inspector. If the UI is on a LAN, **always** set a token.

The access log redacts `?token=` values (`token=[redacted]`), for HTTP requests and WebSocket handshakes alike, so the secret does not reach the terminal or a log file. The `Authorization` header and the auth cookie are never logged.

## Expose it to the internet

Vendors cannot POST to `127.0.0.1`. Tunnel it:

```bash
# terminal 1
hookyard --host 127.0.0.1 --port 4242 --github-secret "$GH_SECRET" --token "$HOOKYARD_TOKEN"

# terminal 2
cloudflared tunnel --url http://127.0.0.1:4242
# or: ngrok http 4242
```

Put the public URL + `/b/demo` in the vendor dashboard. Keep `--host 127.0.0.1` so only the tunnel can reach hookyard.

Without a token the UI, `/api`, and `/ws` are only served to a local `Host`: `localhost`, a single-label or private-use name (`mypc`, `printer.local`), or an IP literal (catch URLs and `/health` stay reachable from anywhere). A tunnel domain is a public hostname, so pass `--token` (recommended) or trust it explicitly with `--allow-host your-tunnel.example` (or `HOOKYARD_ALLOWED_HOSTS`).

`--host 0.0.0.0` binds all interfaces. hookyard **warns** on stderr. Without `--token` it warns again.

### Docker

```bash
HOOKYARD_TOKEN=pick-a-token docker compose up --build
# UI: http://127.0.0.1:4242/?token=pick-a-token
# data: named volume hookyard-data  (/data/hookyard.json)
```

Compose publishes **`127.0.0.1:4242`**, not `0.0.0.0`. The image runs as uid `10001` and has a `/health` HEALTHCHECK.

## Signature verification

Pass secrets on the CLI or via env. Each captured request gets `signatures: { github: true/false, ... }` for secrets you configured.

| Provider | Header(s) | Flag / env |
| --- | --- | --- |
| GitHub | `X-Hub-Signature-256` (`sha256=hex`) | `--github-secret` / `HOOKYARD_GITHUB_SECRET` |
| Stripe | `Stripe-Signature` (`t=…,v1=…`, multiple `v1` allowed) | `--stripe-secret` / `HOOKYARD_STRIPE_SECRET` |
| Slack | `X-Slack-Request-Timestamp` + `X-Slack-Signature` | `--slack-secret` / `HOOKYARD_SLACK_SECRET` |
| Discord | `X-Signature-Ed25519` + `X-Signature-Timestamp` | `--discord-public-key` / `HOOKYARD_DISCORD_PUBLIC_KEY` (needs `hookyard[discord]`) |
| Svix / Standard Webhooks | `Svix-Id` + `Svix-Timestamp` + `Svix-Signature` (`Webhook-*` aliases) | `--svix-secret` / `HOOKYARD_SVIX_SECRET` (the `whsec_…` value) |
| Any HMAC-SHA256 service | configurable (default `X-Signature`), hex or base64 digest | `--hmac-secret` / `HOOKYARD_HMAC_SECRET` + `--hmac-header` |

GitHub/Stripe/Slack use HMAC compare (timing-safe, equal-length). Stripe timestamps must be within 300 seconds. Slack signs the **raw bytes**, not a UTF-8 round-trip. Svix (and every Standard Webhooks sender) signs `{id}.{timestamp}.{body}` with the base64-decoded secret; the timestamp must be within 300 seconds and the header may list several space-separated `v1,<base64>` signatures.

Slack's Events API handshake (`{"type": "url_verification", "challenge": "…"}`) is answered with the challenge value, so a request URL can be registered against a bin; the handshake itself is still captured.

The generic HMAC verifier covers every service that just signs the raw body with HMAC-SHA256 — Shopify (`--hmac-header x-shopify-hmac-sha256`, base64 digest), Contentful, Telegram-style bots, your own services. The digest is accepted as hex **or** base64 of the same MAC.

If you pass a Discord public key but PyNaCl is missing, the CLI warns at startup.

## Replay (SSRF-safe)

`POST /api/bins/{bin}/{id}/replay` `{ "target": "http://127.0.0.1:3000/hook" }`

hookyard **resolves DNS** and checks every address:

- loopback (`127.0.0.0/8`, `::1`) — always allowed
- RFC1918 (`10/8`, `172.16/12`, `192.168/16`) — allowed
- `172.32.0.0/8` is **public** and blocked (hostname prefix `172.` is not trusted)
- link-local, unspecified (`0.0.0.0`), multicast, reserved — blocked
- well-known metadata addresses and hostnames (`169.254.169.254`, AWS IPv6 `fd00:ec2::254`, GCP IPv6 `fd20:ce::254`, Alibaba `100.100.100.200`, Azure `168.63.129.16`, Oracle `192.0.0.192`, `metadata.google.internal`) — blocked **even with** `--allow-remote-replay`
- IPv4-mapped IPv6, and the IPv4 address embedded in 6to4 (`2002::/16`), Teredo (`2001::/32`), the NAT64 well-known prefix (`64:ff9b::/96`), or ISATAP (`…:0:5efe:V4`), are classified by the address they really reach; `64:ff9b:1::/48` is left alone because RFC 8215 promises no embedded layout

`--allow-remote-replay` only unlocks public unicast IPs. Hop-by-hop headers (`Host`, `Content-Length`, `Connection`, …) are stripped. Credential headers (`Authorization`, `Cookie`, `X-Api-Key`, `X-Auth-Token`) are dropped when a redirect leaves the target origin, and kept for a same-origin redirect. The address of the socket that was actually connected is checked too (before TLS), so a DNS-rebinding host cannot slip past the resolution-time check, and environment proxies are ignored for replay. Replay response bodies are capped at 64 KB, and gzip/deflate bodies are decoded first (unsupported encodings stay as-is).

Replay is rate limited and audited:

- The cap is **10 attempts per minute** by default. Change it with `--replay-rate-limit N` or `HOOKYARD_REPLAY_RATE_LIMIT`; zero, negative, and non-numeric values fail at startup.
- A sliding 60-second window is shared by every replay caller on the inspector (UI, scripts, and MCP). Over the cap, `POST /api/bins/{id}/{req}/replay` returns `429` with a `Retry-After` header and `{ "error", "limit", "retry_after" }` in the body, and never contacts the target.
- Every attempt that reaches execution is audited, including rate-limited ones (`status` `429`) and connection failures (`status` `0`). Each entry has only `time`, `bin`, `host`, and `status` — never bodies, headers, query strings, credentials, or full URLs.
- Entries are emitted on the `hookyard.audit` logger and kept in a bounded in-memory ring buffer, readable at `GET /api/replay-audit?limit=N` (token-protected like the rest of `/api`).

## OpenAPI replay targets

If your receiving service has an OpenAPI 3 **JSON or YAML** document, hookyard can match a captured `method` + `path` to an operation and suggest the replay URL:

```bash
hookyard --openapi ./openapi.json
# YAML needs PyYAML: pip install -e ".[yaml]"
hookyard --openapi ./openapi.yaml
# spec servers point at production? override suggestions for your local service:
hookyard --openapi ./openapi.json --openapi-base-url http://127.0.0.1:3000
```

The UI pre-fills the replay target for a matching request and shows the operation id. `GET /api/bins/{id}/{req}/openapi` returns the same data for scripts.

- OpenAPI **3.0 and 3.1**, JSON or YAML. YAML is read for `.yaml`/`.yml` paths and needs the optional PyYAML extra (`hookyard[yaml]`).
- Server precedence: operation → path → root document. Relative server URLs need `--openapi-base-url`.
- Matching prefers a concrete path over a templated one (`/pets/mine` wins over `/pets/{id}` even when the template is declared first); between templates, the one with fewer parameters wins.
- `{param}` placeholders use path-parameter examples, defaults, or enums and are URL-encoded. Unknown placeholders stay as `{param}` for you to fill.
- Example bodies come from `example`/`examples`, or are generated from the schema with local `$ref`s resolved.
- This only suggests a URL. Replay still runs the SSRF checks above.

## Signed replay presets

Stripe and Slack reject stale signatures, and your local secret is usually different from the vendor's. A preset file gives replay a named target plus a signing provider; hookyard recomputes the signature from the captured body with the secrets you already configured.

```json
{
  "presets": [
    {"name": "local-stripe", "target": "http://127.0.0.1:3000/webhooks/stripe", "sign": "stripe"},
    {"name": "local-github", "target": "http://127.0.0.1:3000/webhooks/github", "sign": "github"},
    {"name": "local-any", "target": "http://127.0.0.1:3000/hooks", "sign": "hmac"},
    {"name": "plain", "target": "http://127.0.0.1:3000/hooks"}
  ]
}
```

```bash
hookyard --stripe-secret "$STRIPE_WHSEC" --replay-presets ./presets.json
```

- Presets never contain secrets. Signing reuses `--github-secret`, `--stripe-secret`, `--slack-secret`, `--svix-secret`, or `--hmac-secret` (`HOOKYARD_*` works too).
- The UI shows a preset picker. Selecting one fills the target and marks it signed; editing the target switches back to a custom replay.
- `POST /api/bins/{id}/{req}/replay` accepts `{ "preset": "local-stripe" }` instead of `{ "target": … }`.
- A missing secret fails before any network call. Preset targets still go through the SSRF checks above.
- `GET /api/presets` lists names, targets, and providers without secrets.
- Discord is not supported: hookyard only has the public key, so it cannot sign.

## Request diffing

Compare two captured requests in the same bin:

```bash
curl -s "http://127.0.0.1:4242/api/bins/demo/diff?left=ID1&right=ID2" \
  | python -m json.tool
```

The response summarizes both requests and reports changed scalar fields,
header additions/removals/changes (names are case-insensitive), and a unified
body diff. JSON bodies are pretty-printed before diffing. The detail pane has a
"Compare with…" picker that uses the same endpoint. Diffs are read-only and
never cross bins.

## Copy as cURL

The detail pane has a **Copy as cURL** button that turns the selected capture
into a POSIX-shell command with the same method, end-to-end headers, and body:

```bash
curl --globoff --request POST 'http://127.0.0.1:3000/webhook' \
  -H 'content-type: application/json' \
  --data-raw '{"hello":"world"}'
```

- `GET /api/bins/{id}/{req}/curl?target=…&redact=true|false` returns
  `{ "curl": "…" }`. `target` must be an http(s) URL (default
  `http://127.0.0.1:3000/webhook`); `redact=true` replaces credential headers
  (`Authorization`, `Cookie`, API keys) with `[redacted]`.
- Hop-by-hop headers (`Host`, `Content-Length`, `Connection`, …) are left out
  because curl recomputes them; `--globoff` keeps `{}` and `[]` literal.
- Arguments are quoted for POSIX shells, so quotes, newlines, `$`, and
  backticks in a body survive a copy/paste. The command is only text: it
  contacts nothing until you run it.

## Discord Interactions

If the JSON body has `"type": 1` (PING), hookyard answers `{ "type": 1 }` **only when**:

1. `--discord-public-key` is set, and
2. Ed25519 verifies.

Without a key, PING returns `401`. That stops a public bind from being used as a fake Interactions endpoint.

## MCP server for AI agents

`hookyard mcp` exposes a running inspector to MCP clients over stdio. Most
tools are read-only: they list bins, search requests, read one request,
compare two requests, suggest replay targets, build curl commands, list
presets, and read the replay audit. It cannot clear an individual bin.
`export_bin` writes a portable archive file; `import_bin` validates an archive
and writes it to the data file named by `HOOKYARD_DATA_FILE` (the same file the
inspector uses with `--data-file`). `prune_bins` applies `HOOKYARD_MAX_BINS` /
`HOOKYARD_MAX_AGE_DAYS`; pass `dry_run: true` to preview. `pin_bin` toggles the
retention protection of one bin, and `purge_bin` removes a bin (and its pin)
entirely. `replay_request` is
only registered when you opt in with `HOOKYARD_MCP_ALLOW_REPLAY=1`; it still
goes through the inspector's SSRF and redirect checks and shares the same
replay limiter and audit trail. A `429` is surfaced to the agent as an error
(never retried); raise the inspector's `HOOKYARD_REPLAY_RATE_LIMIT` if you
need more than 10 replays per minute.

```bash
pip install -e ".[mcp]"
# terminal 1
hookyard --port 4242 --data-file ./hookyard.json \
  --token "$HOOKYARD_TOKEN" --openapi ./openapi.json
# terminal 2 (or your MCP client)
HOOKYARD_URL=http://127.0.0.1:4242 \
HOOKYARD_TOKEN="$HOOKYARD_TOKEN" \
HOOKYARD_DATA_FILE=./hookyard.json \
hookyard mcp
# add HOOKYARD_MCP_ALLOW_REPLAY=1 to enable replay_request
```

| Tool | What it does |
| --- | --- |
| `health` | Check the local inspector. |
| `list_bins` | List bins that have captured webhooks. |
| `list_requests` | List recent requests without bodies; optional `q` and `method` filters. |
| `get_request` | Read one request with headers, body, and signature results. |
| `suggest_replay` | Match the request to the loaded OpenAPI spec and suggest a target. |
| `list_presets` | List replay presets (names, targets, providers; no secrets). |
| `diff_requests` | Compare two captured requests in one bin (scalars, headers, unified body diff). |
| `export_curl` | Build a curl command for one request; credential headers are redacted unless `include_sensitive_headers: true`. |
| `list_replay_audit` | Recent replay attempts (`time`, `bin`, `host`, `status` only). |
| `pin_bin` | Pin or unpin a bin so retention keeps it. |
| `purge_bin` | Remove a bin and its pin entirely (unlike clearing it). |
| `export_bin` | Write one bin to a portable, versioned JSON archive. Requires `HOOKYARD_DATA_FILE`. |
| `import_bin` | Import an archive; `rename: true` resolves an existing bin name. Requires `HOOKYARD_DATA_FILE`. |
| `prune_bins` | Apply retention; `dry_run: true` previews. Requires `HOOKYARD_DATA_FILE`. |
| `replay_request` | Replay to a target or preset. Only with `HOOKYARD_MCP_ALLOW_REPLAY=1`; shares the inspector's rate limiter and audit. |

`import_bin` and `prune_bins` write directly to `HOOKYARD_DATA_FILE`. Avoid
writing while another inspector is actively capturing to the same file: each
writer remembers the file it read and refuses to replace one that changed in
the meantime (`changed on disk since it was loaded`), so one of the two sides
fails loudly instead of erasing the other's changes - but it still fails.
`pin_bin` and `purge_bin` go through the running inspector instead, so they do
not have that race.

Example client configuration:

```json
{
  "mcpServers": {
    "hookyard": {
      "command": "hookyard",
      "args": ["mcp"],
      "env": {
        "HOOKYARD_URL": "http://127.0.0.1:4242",
        "HOOKYARD_TOKEN": "your-token",
        "HOOKYARD_DATA_FILE": "./hookyard.json"
      }
    }
  }
}
```

For Claude Code:

```bash
claude mcp add hookyard \
  -e HOOKYARD_URL=http://127.0.0.1:4242 \
  -e HOOKYARD_TOKEN="$HOOKYARD_TOKEN" \
  -e HOOKYARD_DATA_FILE=./hookyard.json \
  -- hookyard mcp
```

MCP output is local-only and bounded. `Authorization`, `Cookie`, and API-key
headers are redacted by default; pass `include_sensitive_headers: true` to
`get_request` when you intentionally need them. Bodies are truncated to 20,000
characters by default, OpenAPI example bodies to 4,000, and replay response
bodies and headers are bounded/redacted too. Captured webhook payloads can
contain live secrets — review them before sending the output anywhere. Archives
written by `export_bin` contain those same headers and bodies; treat them like
the data file.

## CLI

```bash
hookyard --host 127.0.0.1 --port 4242 \
  --token "$HOOKYARD_TOKEN" \
  --github-secret "$GH_SECRET" \
  --stripe-secret "$STRIPE_WHSEC" \
  --slack-secret "$SLACK_SIGNING" \
  --discord-public-key "$DISCORD_PUBLIC_KEY" \
  --allow-remote-replay   # optional, still blocks metadata
```

```text
--host                  default 127.0.0.1
--port                  default 4242
--token                 protect UI + /api
--allow-host HOST       trust a hostname for the UI/API without a token
                        (repeatable; or HOOKYARD_ALLOWED_HOSTS)
--github-secret
--stripe-secret
--slack-secret
--discord-public-key
--svix-secret           Svix / Standard Webhooks verification (whsec_… value)
--hmac-secret           raw HMAC-SHA256 verification (hex or base64 digest)
--hmac-header           header that carries it (default x-signature; Shopify: x-shopify-hmac-sha256)
--allow-remote-replay
--data-file PATH         persist bins as JSON (or HOOKYARD_DATA_FILE)
--openapi PATH           OpenAPI 3 JSON or YAML spec for replay target suggestions (or HOOKYARD_OPENAPI)
--openapi-base-url URL   override spec servers, e.g. http://127.0.0.1:3000 (or HOOKYARD_OPENAPI_BASE_URL)
--replay-presets PATH    named replay targets + signing providers (or HOOKYARD_REPLAY_PRESETS)
--replay-rate-limit N    max replay attempts per minute (or HOOKYARD_REPLAY_RATE_LIMIT; default 10)
--max-bins N             keep the newest N bins (or HOOKYARD_MAX_BINS)
--max-age-days N         drop bins idle for N days (or HOOKYARD_MAX_AGE_DAYS)
--version

export <bin> -o PATH     write a portable archive of one bin (needs --data-file)
share <bin> -o PATH      write a static HTML snapshot (needs --data-file;
                         --include-sensitive keeps credential headers, --limit N)
tail [bin]               follow a running inspector (no data file needed;
                         --q TEXT, --method M, --body, --json, --once)
list [bin]               show the bins in a data file, or one bin's newest
                         requests (needs --data-file; --limit N, --body, --json,
                         --q TEXT, --method M)
replay <bin> <request>    re-send one stored request to --to URL (needs
                         --data-file; --allow-remote, --timeout S, --json)
diff <bin> <left> <right> compare two stored requests (needs --data-file;
                         ids or latest/oldest; --json)
import PATH [--rename]   import an archive or a share snapshot (needs --data-file)
prune [--dry-run]        apply retention to a data file (needs --data-file)
pin <bin> [--unpin]      protect a bin from retention (needs --data-file)
purge <bin>              remove a bin and its pin (needs --data-file)
```

`hookyard tail` follows a running inspector from the terminal by polling the
same token-protected API (the base install needs no WebSocket client):

```bash
hookyard tail demo --url http://127.0.0.1:4242 --token "$HOOKYARD_TOKEN"
hookyard tail demo --method POST --q stripe   # only matching new requests
hookyard tail demo --once --json --body > events.jsonl
```

It prints only requests that arrive after it starts, oldest first. `--interval`
sets the poll interval (minimum 0.1 s), `--once` prints one poll and exits,
`--body` includes payloads, and `--json` prints one JSON object per line.
`--q TEXT` and `--method METHOD` narrow the feed with the same match as the UI
search: text is matched case-insensitively against path, query string, body,
and headers, and the method filter is case-insensitive.
`--url` and `--token` also read `HOOKYARD_URL` and `HOOKYARD_TOKEN`.
Control characters in captured values are shown escaped (`\x1b`, `\r`) so a
payload cannot recolor or overwrite your terminal; newline and tab stay
readable, and `--json` output is unchanged.

`hookyard list`, `hookyard replay`, and `hookyard diff` work offline against
a data file: `list` prints every bin (request count, pin state, newest capture)
or one bin's newest requests (`--limit`, `--body`, `--json`, and the same
`--q`/`--method` filters as `tail`), `replay` re-sends
one stored request (by id, or `latest`/`oldest`; an exact id wins over the
keyword) to `--to URL`, and `diff <bin> <left> <right>` compares two stored
requests (changed scalars, header additions/removals/changes, and a unified
body diff; `--json` prints the same document as the API). Replay keeps the
inspector's SSRF checks: metadata addresses stay blocked, public targets need
`--allow-remote`, redirects drop credentials across origins, and the response
body is capped at 64 KB. None of the three commands writes the data file.

## kodyaz umbrella CLI

`kodyaz` is one entry point for the tools in this package:

```bash
kodyaz --version
kodyaz hookyard --port 4242
kodyaz mcp
kodyaz openapi ./openapi.json --operation stripeWebhook
kodyaz openapi ./openapi.json --json > operations.json
```

`kodyaz hookyard` and `kodyaz mcp` delegate to the existing commands. `kodyaz openapi` lists operations with their suggested replay target and example body; `--base-url` overrides spec servers and `--operation` filters by `operationId`. Invalid specs exit `2`; a filter with no match exits `1`.

## HTTP API

| Method | Path | Body / notes |
| --- | --- | --- |
| POST | `/api/bins` | `{ "id": "demo" }` optional; random id if omitted |
| POST | `/api/bins/import` | archive document; `?rename=true` resolves an existing name; `400` for an invalid archive or conflict |
| GET | `/api/bins` | `{ "bins": [...], "pinned": [...] }` |
| GET | `/api/bins/{id}/export` | versioned archive of one bin (`404` if unknown) |
| GET | `/api/bins/{id}/share` | static HTML snapshot; `redact=false` keeps sensitive headers, `limit=N` shares the newest N (`404` if unknown) |
| PUT | `/api/bins/{id}/pin` | `{ "pinned": true\|false }` (empty body pins; `404` for an unknown bin) |
| GET | `/api/presets` | replay presets (name, target, sign; no secrets) |
| GET | `/api/bins/{id}` | recent requests; optional `q`, `method`, `limit`, and `include_body` filters |
| GET | `/api/bins/{id}/{req}` | one request + `pretty` JSON |
| GET | `/api/bins/{id}/{req}/openapi` | matched OpenAPI operation + suggested replay target |
| GET | `/api/bins/{id}/{req}/curl` | `target` (http(s), default local webhook) and `redact=true`; returns `{ "curl": "…" }` |
| GET | `/api/bins/{id}/diff?left={req}&right={req}` | read-only diff of two requests in the bin |
| DELETE | `/api/bins/{id}` | clear; `?purge=true` removes the bin and its pin (`404` if unknown) |
| DELETE | `/api/bins/{id}/{req}` | delete one captured request (`404` if unknown); the bin and its pin stay |
| POST | `/api/bins/{id}/{req}/replay` | `{ "target": "http://127.0.0.1:3000/x" }` or `{ "preset": "local-stripe" }`; `429` + `Retry-After` over the rate limit |
| GET | `/api/replay-audit?limit=N` | recent replay audit entries (`time`, `bin`, `host`, `status`) |
| WS | `/ws` | `{ "type": "request", "record": {…} }` |

`GET /api/bins/{id}` filters are applied newest-first before the limit:

- `q` — case-insensitive substring match on path, query string, body, or headers.
- `method` — case-insensitive HTTP method; invalid method tokens return `400`.
- `limit` — `1`–`500`, default `100`.
- `include_body` — `false` omits the `body` field from every record (ids,
  headers, size, and signatures stay). Default `true`. The UI and MCP
  `list_requests` use it so payloads are not transferred just to be discarded.

Without query parameters the response shape is unchanged.

## Library

```python
from hookyard.signatures import verify_github, verify_stripe
from hookyard.app import create_app
from hookyard.replay import replay, host_allowed

assert verify_github(body, header, secret)
ok, reason = host_allowed("127.0.0.1", allow_remote=False)

app = create_app(secrets={"github": "..."}, allow_remote_replay=False, token="ui-secret")
```

`create_app` is a FastAPI app. Mount it behind your own process if you want.

## Security

- Default bind is loopback.
- The UI, `/api`, and `/ws` only accept a local `Host` (localhost, a single-label or private-use name, or an IP literal) when no token is set, or an explicitly trusted `--allow-host` hostname. A DNS-rebinding page keeps its own public hostname in `Host`, so it cannot read captured webhooks even though its `Origin` matches.
- Every non-static response is `X-Frame-Options: DENY`, so another page cannot frame the inspector and clickjack its controls.
- The live WebSocket feed rejects a browser `Origin` that does not match `Host` (or `X-Forwarded-Host` behind a proxy), so a cross-site page cannot read captured webhooks. Non-browser clients that send no `Origin` still connect.
- Unsafe `/api` requests (anything but GET, HEAD, OPTIONS) are refused with `403` when a browser `Origin` does not match `Host` (or `X-Forwarded-Host`). CORS only hides the response, so without this a form or beacon POST from any web page could create bins, import an archive, or trigger a replay on a tokenless inspector. Non-browser clients send no `Origin` and are unaffected; catch URLs stay public.
- The uvicorn log redacts `?token=` values (HTTP access lines and WebSocket handshakes), so a UI or API link cannot leak the bearer secret into logs.
- Replay resolves IPs; metadata stays blocked.
- The MCP client uses a proxy-free opener for loopback calls, keeps the bearer token on the configured origin across redirects, and caps API responses at 8 MiB.
- UI method/path are rendered with `textContent` (no HTML injection from a crafted webhook path).
- Do not commit captured payloads (`hookyard.json` is gitignored); they can contain live secrets. Data files and archives are written owner-only (`0600`) through a unique temp file, but the directory and the payloads themselves still deserve protection.
- Treat `--host 0.0.0.0` without `--token` as “anyone can read my webhooks.”

Full policy: [SECURITY.md](./SECURITY.md).

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| Vendor timeout | You are still on 127.0.0.1. Use a tunnel. |
| Signature invalid | Wrong secret, or body was modified (pretty-print is display-only; raw body is signed). |
| Discord endpoint fails | Install `hookyard[discord]`, pass the **public** key. PINGs without a key are 401 by design. |
| Replay rejected | Target resolved to a public or metadata IP. Point at localhost or pass `--allow-remote-replay`. |
| UI 401 | Open `/?token=…` or send `Authorization: Bearer`. |
| UI empty | Wrong bin name; click **Open bin**. WS needs same origin (and token query if set). |
| History gone | In-memory. Expected after restart unless `--data-file`; retention may also have pruned old bins. |
| `changed on disk since it was loaded` | Another process wrote the data file (a second inspector, `hookyard pin/import/prune`, or an MCP archive tool) while this inspector was running. The inspector refuses to overwrite that change: restart it to reload the file, and stop it before running offline commands that write the same file. |
| Old bins disappeared | Retention is active. Raise `--max-bins` / `--max-age-days` or remove them. |
| `body too large` | Payload > 1 MB. |
| `request body too large` | An API request body exceeded 16 MB (`413`). |

## FAQ

**Is this webhook.site?** Same idea, local, with provider HMAC built in.

**Does it persist to disk?** Only with `--data-file` / `HOOKYARD_DATA_FILE`. Default is memory. Use `--max-bins` / `--max-age-days` to bound a long-lived file. If the file exists but is not valid JSON, hookyard reports an error instead of overwriting it.

**HTTPS?** Terminate TLS on the tunnel / reverse proxy.

## License

Apache-2.0. See [LICENSE](./LICENSE).

Commercial use, modification, and distribution are permitted under the Apache License 2.0. Keep the license text with distributed copies.

<p align="center"><sub>Built by <a href="https://github.com/KodYazicam">KodYazicam</a></sub></p>

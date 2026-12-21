# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.12.20] - 2026-12-21

A capture-robustness patch. A webhook whose query string is not UTF-8 is captured instead of answered with 500.

Related: [#331 - fix: capture a webhook whose query string is not UTF-8](https://github.com/KodYazicam/hookyard/pull/331).

### Fixed

- The catch handler stored the query with `str(request.url.query)`, and Starlette decodes the raw query bytes as UTF-8 strictly: one invalid byte raised `UnicodeDecodeError`, so the sender got a 500 and the webhook was lost. The query string is raw bytes on the wire, so it is now decoded like the body (`utf-8`, `errors="replace"`). The token-cookie branch of the auth middleware read `request.url.scheme`, which built the same URL after a successful token match; it now reads `scope["scheme"]`, so a valid token plus one bad byte authenticates and sets the cookie. ([#331](https://github.com/KodYazicam/hookyard/pull/331), closes [#330](https://github.com/KodYazicam/hookyard/issues/330))

## [1.12.19] - 2026-12-21

A curl-fidelity patch. Copy as cURL no longer sends a Content-Type the captured request did not have.

Related: [#329 - fix: keep curl from adding a Content-Type the capture did not send](https://github.com/KodYazicam/hookyard/pull/329).

### Fixed

- The generated curl command forwarded the captured headers and then sent the body with `--data-raw` (or `--data-binary @-`), and curl adds `Content-Type: application/x-www-form-urlencoded` to every `--data*` request that has none. A capture that arrived without a Content-Type replayed with one, so a server that dispatches on the media type saw a different request than the captured webhook. The command now appends `-H 'Content-Type:'` (the empty form removes curl's automatic header) when the capture has a body and no Content-Type of its own; a captured value, empty included, is untouched. ([#329](https://github.com/KodYazicam/hookyard/pull/329), closes [#328](https://github.com/KodYazicam/hookyard/issues/328))

## [1.12.18] - 2026-12-21

A read-consistency patch. Exporting or sharing a bin while webhooks arrive no longer drops its oldest request.

Related: [#327 - fix: read a bin in one snapshot for export, share, and latest/oldest](https://github.com/KodYazicam/hookyard/pull/327).

### Fixed

- `export`, `share`, and the `latest`/`oldest` keywords read a bin as `stats()` and then `list(limit=count)`. A capture between the two calls grew the bin, so the newest `count` rows no longer held the oldest request: archives and share snapshots silently missed it, and `oldest` could resolve to the second-oldest request. All of them (and the MCP `export_bin`) now read one `store.snapshot()`; the HTTP export/share routes already did. ([#327](https://github.com/KodYazicam/hookyard/pull/327), closes [#326](https://github.com/KodYazicam/hookyard/issues/326))

## [1.12.17] - 2026-12-21

A replay-hardening patch. A zone suffix can no longer hide a metadata address from the SSRF block.

Related: [#325 - fix: classify an IPv6 zone-scoped metadata address as metadata](https://github.com/KodYazicam/hookyard/pull/325).

### Fixed

- `IPv6Address` equality and hashing include the zone/scope id, so `fd00:ec2::254%eth0` was not in the metadata set; the ULA range then counted as private and replay allowed it in every mode, even without `--allow-remote-replay`. `_ip_is_blocked()` now classifies the bare address, so a zone suffix cannot hide a metadata address. ([#325](https://github.com/KodYazicam/hookyard/pull/325), closes [#324](https://github.com/KodYazicam/hookyard/issues/324))

## [1.12.16] - 2026-12-21

A UI patch. The inspector's page now works when it is served under a path prefix, and the README no longer promises last-writer-wins for the data file.

Related: [#321 - fix: carry the root path into the UI URLs](https://github.com/KodYazicam/hookyard/pull/321), [#323 - docs: describe the data-file conflict instead of last-writer-wins](https://github.com/KodYazicam/hookyard/pull/323).

### Fixed

- The UI ignored a mount prefix (ASGI `root_path`): the template and script used absolute `/static` and `/api` URLs and built the feed and catch URLs from the origin alone, so a subpath deployment loaded the page without CSS/JS, 404ed every API call, and never connected the live feed. The index route injects the prefix into the template, and app.js reads it from a meta tag for every URL it builds. ([#321](https://github.com/KodYazicam/hookyard/pull/321), closes [#320](https://github.com/KodYazicam/hookyard/issues/320))

### Changed

- The MCP section of the README described concurrent data-file writes as last-writer-wins. The data file carries a disk signature, so one of the writers fails loudly instead of erasing the other's changes; the text now matches the code and the Troubleshooting entry. ([#323](https://github.com/KodYazicam/hookyard/pull/323), closes [#322](https://github.com/KodYazicam/hookyard/issues/322))

## [1.12.15] - 2026-12-20

A subpath-deployment patch. Prefix checks now match the path the router matches, so `--root-path` can no longer skip the API token or break catch URLs.

Related: [#319 - fix: match prefix checks against the route path under a root path](https://github.com/KodYazicam/hookyard/pull/319).

### Fixed

- Served under a subpath, `scope["path"]` carries the mount prefix while the router matches without it, so every prefix decision tested the wrong path: with a root path of `/b` the auth gate took `/b/api/...` for a public catch URL and accepted tokenless API writes even with `--token` set, and with `/hookyard` catch URLs and static assets answered 401. The auth gate, the body-limit exemption, and the response hardening now use `get_route_path(scope)`; the hardening reads it before routing because `Mount` rewrites `scope["root_path"]` in place. ([#319](https://github.com/KodYazicam/hookyard/pull/319), closes [#318](https://github.com/KodYazicam/hookyard/issues/318))

## [1.12.14] - 2026-12-20

A hardening patch. A cross-origin web page can no longer write to the tokenless API, and `tail` no longer reprints a request that re-enters the window before its first poll.

Related: [#316 - fix: raise the tail history floor from the initial window](https://github.com/KodYazicam/hookyard/pull/316), [#317 - fix: refuse cross-origin writes to the API](https://github.com/KodYazicam/hookyard/pull/317).

### Fixed

- CORS hides a response but never stops the request, so any web page could POST to a tokenless inspector: create bins without bound, import an archive with a beacon, and then trigger a replay of a planted record - a blind SSRF proxy into the local network. Unsafe `/api` requests whose browser `Origin` does not match `Host` (or `X-Forwarded-Host` behind a proxy) now answer `403`, the same check the WebSocket feed already uses. Catch URLs, reads, and clients that send no `Origin` are unchanged. ([#317](https://github.com/KodYazicam/hookyard/pull/317), closes [#315](https://github.com/KodYazicam/hookyard/issues/315))

- `hookyard tail` raised its history floor only inside the poll loop, so a delete between the initial fetch and the first poll could bring an older row back into the window and print it as new. The initial window raises the floor too. ([#316](https://github.com/KodYazicam/hookyard/pull/316), closes [#314](https://github.com/KodYazicam/hookyard/issues/314))

## [1.12.13] - 2026-12-20

A data-integrity patch. Retention no longer leaves a pruned bin's unparseable records behind for a later bin that reuses its name.

Related: [#313 - fix: drop a pruned bin's unparsed records](https://github.com/KodYazicam/hookyard/pull/313).

### Fixed

- `JsonFileStore` keeps data-file entries it cannot parse and writes them back on save, but a bin removed by retention left its entries in memory. A bin that later reused the name silently received the deleted bin's records. Pruning now drops them with the bin. ([#313](https://github.com/KodYazicam/hookyard/pull/313), closes [#312](https://github.com/KodYazicam/hookyard/issues/312))

## [1.12.12] - 2026-12-20

A robustness patch. Every member of a multi-member gzip response is decoded, an archive can no longer be written in a form its own importer rejects, and four edge cases now report a clear result instead of failing obscurely.

Related: [#306 - fix: keep the temporary name under NAME_MAX for a long data-file name](https://github.com/KodYazicam/hookyard/pull/306), [#307 - fix: decode every member of a multi-member gzip response](https://github.com/KodYazicam/hookyard/pull/307), [#308 - fix: reject a replay target that carries credentials](https://github.com/KodYazicam/hookyard/pull/308), [#309 - fix: refuse to export an archive its own importer rejects](https://github.com/KodYazicam/hookyard/pull/309), [#310 - fix: keep a history floor so a re-entering tail row is not reprinted](https://github.com/KodYazicam/hookyard/pull/310), [#311 - fix: sanitize a surrogate bin id in the prune tool result](https://github.com/KodYazicam/hookyard/pull/311).

### Fixed

- `write_text_atomic` built its temporary prefix from the whole target name, so a legal NAME_MAX file name made every save fail with `ENAMETOOLONG`. The prefix is capped - the random mkstemp suffix already keeps it unique. ([#306](https://github.com/KodYazicam/hookyard/pull/306), closes [#305](https://github.com/KodYazicam/hookyard/issues/305))

- `_decode_content` decompressed a response once, so a gzip body sent as several concatenated members kept only the first. Every member is decoded now, with the `MAX_RESPONSE_BODY` cap spanning the chain; a truncated member is treated as corrupt and keeps the original bytes. ([#307](https://github.com/KodYazicam/hookyard/pull/307), closes [#300](https://github.com/KodYazicam/hookyard/issues/300))

- A replay target with userinfo (`http://user:pass@127.0.0.1:...`) passed the host check and then always failed DNS. It is rejected up front with a clear message, and a redirect to one is refused the same way. ([#308](https://github.com/KodYazicam/hookyard/pull/308), closes [#301](https://github.com/KodYazicam/hookyard/issues/301))

- `export_payload` validated only the bin id, so a record that strict import refuses (a reserved id, a duplicate id - possible because data files load non-strictly) was embedded in an archive its own importer rejects. The payload is validated with the importer's rules: `hookyard export` fails loudly and `hookyard share` omits the archive block instead of claiming it. ([#309](https://github.com/KodYazicam/hookyard/pull/309), closes [#302](https://github.com/KodYazicam/hookyard/issues/302))

- `hookyard tail` forgot every id that left the API window, so a delete that brought an old row back printed it as new. The oldest row of each poll now raises a monotonic history floor: rows at or below it are recognized as history when they re-enter, while memory stays bounded by the window. ([#310](https://github.com/KodYazicam/hookyard/pull/310), closes [#303](https://github.com/KodYazicam/hookyard/issues/303))

- `prune_bins` returned bin ids from the data file verbatim; a lone surrogate made the MCP SDK's serializer fail after the prune was already persisted. Tool results are sanitized with `errors="replace"`, the same way `SafeJSONResponse` sanitizes API responses. ([#311](https://github.com/KodYazicam/hookyard/pull/311), closes [#304](https://github.com/KodYazicam/hookyard/issues/304))

## [1.12.11] - 2026-12-20

A data-safety patch. A save no longer deletes records it could not parse, repeated request headers are kept, and three bounded-state bugs are closed.

Related: [#291 - fix: keep unparseable data-file records across a save](https://github.com/KodYazicam/hookyard/pull/291), [#293 - fix: combine repeated request headers instead of keeping the last](https://github.com/KodYazicam/hookyard/pull/293), [#295 - fix: cap the host kept in the replay audit to a DNS name length](https://github.com/KodYazicam/hookyard/pull/295), [#297 - fix: persist a bin created through ensure_bin](https://github.com/KodYazicam/hookyard/pull/297), [#299 - fix: validate a retention configuration before applying any of it](https://github.com/KodYazicam/hookyard/pull/299).

### Fixed

- A record the data file cannot parse is skipped at load, but the next save rewrote the whole file from the filtered snapshot and permanently deleted it - including its captured payload. The raw entries are now kept and written back after their bin's records; an explicit clear or removal of the bin drops them. ([#291](https://github.com/KodYazicam/hookyard/pull/291), closes [#290](https://github.com/KodYazicam/hookyard/issues/290))

- A repeated request header was collapsed to its last value (`dict(headers.items())`): `X-A: one` + `X-A: two` was captured as `two`, and `Cookie: a=1` + `Cookie: b=2` as `b=2`, so the inspector showed and replayed less than the sender sent. Repeats are combined with `, ` (RFC 9110) and cookies with `; ` (RFC 6265). ([#293](https://github.com/KodYazicam/hookyard/pull/293), closes [#292](https://github.com/KodYazicam/hookyard/issues/292))

- The bounded replay audit kept the full host name of a target: a megabyte-long host inside the API body cap was retained in each of 200 entries. It is capped at 253 characters, the longest DNS name. ([#295](https://github.com/KodYazicam/hookyard/pull/295), closes [#294](https://github.com/KodYazicam/hookyard/issues/294))

- `JsonFileStore.ensure_bin` was the one mutator it did not override, so the bin existed only in memory and a following `create_bin` saw it and skipped the save too. It persists now, and `create_bin` delegates to it. ([#297](https://github.com/KodYazicam/hookyard/pull/297), closes [#296](https://github.com/KodYazicam/hookyard/issues/296))

- `configure_retention` assigned `max_bins` before validating `max_age_days`, so a rejected configuration left the store half-changed. Both values are validated first. ([#299](https://github.com/KodYazicam/hookyard/pull/299), closes [#298](https://github.com/KodYazicam/hookyard/issues/298))

## [1.12.10] - 2026-12-20

A hardening patch. Archiving can no longer overwrite the data file it reads, shared OpenAPI examples are bounded, a binary signing secret verifies instead of crashing the capture, and an unparseable inspector response is reported cleanly.

Related: [#280 - fix: refuse an archive output that names the data file](https://github.com/KodYazicam/hookyard/pull/280), [#281 - fix: format app.py and make the nested-body test version-independent](https://github.com/KodYazicam/hookyard/pull/281), [#283 - fix: bound shared OpenAPI example values by their expanded size](https://github.com/KodYazicam/hookyard/pull/283), [#285 - fix: encode a binary signing secret as the bytes it came from](https://github.com/KodYazicam/hookyard/pull/285), [#287 - fix: report every unparseable inspector response as invalid JSON](https://github.com/KodYazicam/hookyard/pull/287), [#289 - fix: resolve a path parameter schema before reading its example](https://github.com/KodYazicam/hookyard/pull/289).

### Fixed

- `export`, `share`, and MCP `export_bin` accepted an output path that names the data file and atomically replaced the store with the archive or HTML, exiting 0: every other bin and all pins were silently gone. All three now refuse up front (`samefile`, so a symlink or hardlink is caught too) and leave the data file untouched. ([#280](https://github.com/KodYazicam/hookyard/pull/280), closes [#279](https://github.com/KodYazicam/hookyard/issues/279))

- A shared YAML node in an OpenAPI example bypassed `MAX_EXAMPLE_VALUES`: literal `example`/`default`/`const`/`enum` values were reported as one JSON value and media-type examples were not checked at all, while `json.dumps` expands a DAG once per reference. A 474-byte spec became a 10.8 MB body (215 MB at depth 20). Literal examples are counted with a memo per container (linear, a cycle counts as over the cap) and dropped past the cap, like schema-built examples. ([#283](https://github.com/KodYazicam/hookyard/pull/283), closes [#282](https://github.com/KodYazicam/hookyard/issues/282))

- A signing secret that is not valid UTF-8 (argv and environ decode binary bytes with `surrogateescape`) raised `UnicodeEncodeError` inside the capture handler, so every webhook to that inspector answered 500. Secrets are encoded back with `surrogateescape`, so a binary HMAC key verifies against its bytes and a wrong signature is simply `False`. ([#285](https://github.com/KodYazicam/hookyard/pull/285), closes [#284](https://github.com/KodYazicam/hookyard/issues/284))

- `hookyard tail` and the MCP client caught only `json.JSONDecodeError` around `json.loads`, so a response that failed with `UnicodeDecodeError`, an int-digit-limit `ValueError`, or `RecursionError` escaped as a traceback. All are reported as the documented `hookyard returned invalid JSON` now. ([#287](https://github.com/KodYazicam/hookyard/pull/287), closes [#286](https://github.com/KodYazicam/hookyard/issues/286))

- A path parameter whose `schema` is a local `$ref` was never resolved, so the suggested replay target kept the literal `{param}` placeholder. The schema is resolved through the document first, like every other reference. ([#289](https://github.com/KodYazicam/hookyard/pull/289), closes [#288](https://github.com/KodYazicam/hookyard/issues/288))

- CI is green again: `app.py` is ruff-formatted and the nested-body test raises the recursion limit around its request instead of assuming the interpreter default, so it proves the 422 handler on Python 3.10 too. ([#281](https://github.com/KodYazicam/hookyard/pull/281), closes [#278](https://github.com/KodYazicam/hookyard/issues/278))

## [1.12.9] - 2026-12-20

A robustness patch. A deeply nested invalid body answers 422 again, export and share read one consistent snapshot, and an empty header survives Copy as cURL.

Related: [#274 - fix: answer a deeply nested invalid API body with 422](https://github.com/KodYazicam/hookyard/pull/274), [#275 - fix: read export and share from one store snapshot](https://github.com/KodYazicam/hookyard/pull/275), [#277 - fix: send an empty header from the curl command](https://github.com/KodYazicam/hookyard/pull/277).

### Fixed

- A deeply nested invalid API body made the validation-error handler recurse as deep as the input, so it raised `RecursionError` and answered `500` - even though the handler exists to keep unrenderable input from becoming a 500. The echoed input is now kept to 50 levels (`...` past that), so the request answers the usual `422`. ([#274](https://github.com/KodYazicam/hookyard/pull/274), closes [#272](https://github.com/KodYazicam/hookyard/issues/272))

- `GET /api/bins/{id}/export` and `/share` read the request count and the records in two lock acquisitions; a capture in between made the document include the new record but silently drop the oldest one, which was still in the store. Both now read `MemoryStore.snapshot(bin)`, one copy of the whole bin under one lock, and share slices its limit from that. ([#275](https://github.com/KodYazicam/hookyard/pull/275), closes [#273](https://github.com/KodYazicam/hookyard/issues/273))

- Copy as cURL rendered a header with an empty value as `-H 'Name: '`, which curl reads as "remove this header", so the captured header never reached the target. An empty or whitespace-only value now uses curl's `-H 'Name;'` form, matching what `hookyard replay` already sends. ([#277](https://github.com/KodYazicam/hookyard/pull/277), closes [#276](https://github.com/KodYazicam/hookyard/issues/276))

## [1.12.8] - 2026-12-20

A read-limit and URL-validation patch. The API export and share no longer stop at the capture cap, and replay and curl targets with an invalid port are rejected up front.

Related: [#267 - fix: skip an OpenAPI server URL with an invalid port](https://github.com/KodYazicam/hookyard/pull/267), [#269 - fix: read a bin past the capture limit in the API export and share](https://github.com/KodYazicam/hookyard/pull/269), [#271 - fix: reject a replay or curl target with an invalid port](https://github.com/KodYazicam/hookyard/pull/271).

### Fixed

- An OpenAPI server URL with a non-numeric or out-of-range port was offered as a replay target because only the scheme and netloc were checked; `.port` is parsed now, so such a server is skipped like any other malformed URL. ([#267](https://github.com/KodYazicam/hookyard/pull/267), closes [#266](https://github.com/KodYazicam/hookyard/issues/266))

- `GET /api/bins/{id}/export` and `GET /api/bins/{id}/share` read through the 500-record capture cap even though a data file may hold more per bin, so an export of a 600-record bin quietly held 500 and even an explicit share limit was clamped to the cap. Both read the real count from `store.stats(bin)` now, like the offline commands fixed in #261. ([#269](https://github.com/KodYazicam/hookyard/pull/269), closes [#268](https://github.com/KodYazicam/hookyard/issues/268))

- `replay()` and the `curl` endpoint accepted a target with a non-numeric or out-of-range port (`http://h:notaport`), so a replay ended as an opaque `replay failed` and the curl snippet was unusable. Both touch `.port` now, like every other URL entry point, and answer the usual `target must be http(s)` / `400` instead. ([#271](https://github.com/KodYazicam/hookyard/pull/271), closes [#270](https://github.com/KodYazicam/hookyard/issues/270))

## [1.12.7] - 2026-12-19

A hardening patch. API request bodies are bounded, two data-file races and one import race are closed, a shared OpenAPI schema no longer explodes, and offline reads no longer stop at the capture cap.

Related: [#251 - fix: bound API request bodies before FastAPI buffers them](https://github.com/KodYazicam/hookyard/pull/251), [#253 - fix: capture the data-file identity before reading it](https://github.com/KodYazicam/hookyard/pull/253), [#255 - fix: choose the import bin name again when a concurrent import takes it](https://github.com/KodYazicam/hookyard/pull/255), [#258 - fix: resolve an over-long array index in a $ref as unresolved](https://github.com/KodYazicam/hookyard/pull/258), [#259 - fix: expand a shared OpenAPI schema once and cap the example size](https://github.com/KodYazicam/hookyard/pull/259), [#261 - fix: read a bin past the capture limit in offline commands](https://github.com/KodYazicam/hookyard/pull/261), [#264 - fix: report an unreadable data file during import with exit code 2](https://github.com/KodYazicam/hookyard/pull/264), [#265 - fix: reject an --openapi-base-url with an invalid port](https://github.com/KodYazicam/hookyard/pull/265).

### Fixed

- Every JSON API route let FastAPI read and JSON-parse the whole request body before a handler ran (uvicorn does not cap it either), so one request could exhaust memory: a 32 MB import body peaked at 64 MB. A pure ASGI middleware rejects a declared `Content-Length` over the cap up front, counts the body while it is read so a chunked request is bounded too, and answers `413` past `MAX_API_BODY` (16 MB); `/b/` stays exempt because it streams and enforces `MAX_BODY` itself. ([#251](https://github.com/KodYazicam/hookyard/pull/251), closes [#250](https://github.com/KodYazicam/hookyard/issues/250))

- An in-place writer (`cp`, a shell redirect, many editors) keeps the inode, so when it rewrote the data file between the read and the `fstat`, the store recorded the new identity while holding the old text, and the next save erased that writer's change. The descriptor is now `fstat`-ed before and after the read, and both the second `fstat` and the path signature must match the pre-read signature or the load retries. ([#253](https://github.com/KodYazicam/hookyard/pull/253), closes [#252](https://github.com/KodYazicam/hookyard/issues/252))

- Concurrent imports with `rename=True` could pick the same free bin name, and all but one failed with a raw `ValueError`. The insert retries on a new `BinExistsError` - a `ValueError` subclass, so a data-file conflict from the same call is not mistaken for a collision - with a fresh listing; with `rename=False` the retry becomes the documented `ArchiveError` with the rename hint. ([#255](https://github.com/KodYazicam/hookyard/pull/255), closes [#254](https://github.com/KodYazicam/hookyard/issues/254))

- An array-index `$ref` token longer than 4300 digits hit CPython's int-conversion limit and crashed `_resolve` with `ValueError`; it is now unresolved like every other invalid JSON Pointer. ([#258](https://github.com/KodYazicam/hookyard/pull/258), closes [#256](https://github.com/KodYazicam/hookyard/issues/256))

- A DAG of `$ref`s expanded `fanout^depth` times when building an example body (a 3 KB spec took 29 s at startup), and even memoized the expanded example serialized to 220 MB. Examples are cached per resolved schema and carry their expanded size, and a schema past `MAX_EXAMPLE_VALUES` (10 000 JSON values) is dropped; the same spec now builds in milliseconds. ([#259](https://github.com/KodYazicam/hookyard/pull/259), closes [#257](https://github.com/KodYazicam/hookyard/issues/257))

- `export`, `share`, `latest`/`oldest` resolution, MCP `export_bin`, and `list --limit` read through the 500-record capture cap even though a data file may hold more, so `export` exited 0 after silently dropping records. They now read the real count from `store.stats(bin)`, and an explicit `--limit` is no longer clamped to the capture cap. ([#261](https://github.com/KodYazicam/hookyard/pull/261), closes [#260](https://github.com/KodYazicam/hookyard/issues/260))

- `hookyard import` exited 1 for an unreadable data file while every other command exits 2. The store is opened in its own `try` now, and the archive-conflict handler keeps its exit code 1. ([#264](https://github.com/KodYazicam/hookyard/pull/264), closes [#263](https://github.com/KodYazicam/hookyard/issues/263))

- `--openapi-base-url` accepted `http://h:notaport` because only the scheme and netloc were checked; the port is parsed now, so startup reports the usual `--openapi-base-url must be an http(s) URL` error instead of suggesting unusable replay targets. ([#265](https://github.com/KodYazicam/hookyard/pull/265), closes [#262](https://github.com/KodYazicam/hookyard/issues/262))

## [1.12.6] - 2026-12-19

A curl-snippet patch. A NUL body that starts with a dash now reaches the target unchanged.

Related: [#249 - fix: never start the piped printf format with a dash](https://github.com/KodYazicam/hookyard/pull/249).

### Fixed

- The piped `printf` format for a body containing NUL started with `-` when the body did, and dash reads that as options (`Illegal option -a`) and writes nothing: the generated curl command sent an empty body. A leading dash is now written as its octal escape (`\055`), so the format starts with a backslash and every POSIX printf prints it as data. ([#249](https://github.com/KodYazicam/hookyard/pull/249), closes [#248](https://github.com/KodYazicam/hookyard/issues/248))

## [1.12.5] - 2026-12-19

A data-file safety patch. Two saves racing at the same time can no longer silently lose one of them.

Related: [#247 - fix: check the data file right before the rename](https://github.com/KodYazicam/hookyard/pull/247).

### Fixed

- The data-file identity check ran before the whole serialized write, so two processes saving at the same time could both pass it and the second rename erased the first, already acknowledged, save. `write_text_atomic` now runs the check through a `before_replace` callback with the finished temporary file in place and the target untouched, one syscall before the rename; a conflict raises `DataFileConflictError` and leaves no temporary file behind. ([#247](https://github.com/KodYazicam/hookyard/pull/247), closes [#246](https://github.com/KodYazicam/hookyard/issues/246))

## [1.12.4] - 2026-12-19

A hardening patch. Two untrusted-input scans are linear again, and the data file, the curl command, preset validation, and OpenAPI reference handling each keep or report what they should.

Related: [#229 - fix: match OpenAPI path segments without backtracking](https://github.com/KodYazicam/hookyard/pull/229), [#231 - fix: report an unbuildable YAML timestamp instead of crashing](https://github.com/KodYazicam/hookyard/pull/231), [#233 - fix: show a body change that only touches line terminators](https://github.com/KodYazicam/hookyard/pull/233), [#235 - fix: name the preset when its target URL cannot be parsed](https://github.com/KodYazicam/hookyard/pull/235), [#237 - fix: resolve every valid local JSON Pointer form](https://github.com/KodYazicam/hookyard/pull/237), [#239 - fix: find the embedded archive without rescanning the input](https://github.com/KodYazicam/hookyard/pull/239), [#241 - fix: answer a data-file conflict during import as a 500](https://github.com/KodYazicam/hookyard/pull/241), [#243 - fix: record the identity the save installed, not the path's](https://github.com/KodYazicam/hookyard/pull/243), [#245 - fix: keep a NUL body and header line breaks out of the curl command](https://github.com/KodYazicam/hookyard/pull/245).

### Fixed

- OpenAPI path segments are matched by walking their literals instead of building a `[^/]+` regex per parameter. A segment with several adjacent parameters backtracked exponentially (1601 characters took 1.5 s) and `/api/bins/{bin}/{id}/openapi` ran it on the event loop, so one long captured path froze the inspector. ([#229](https://github.com/KodYazicam/hookyard/pull/229), closes [#228](https://github.com/KodYazicam/hookyard/issues/228))

- A YAML spec carrying a date PyYAML cannot build (`!!timestamp 0000-01-01`) crashed `hookyard --openapi` with a traceback: its timestamp constructor raises `AttributeError`, `ValueError`, or `OverflowError` instead of `YAMLError`. All of them now report the usual `<file> is not valid YAML` error. ([#231](https://github.com/KodYazicam/hookyard/pull/231), closes [#230](https://github.com/KodYazicam/hookyard/issues/230))

- The request diff reported a changed body but rendered an empty unified diff when two bodies differed only in line terminators (`"hello\n"` vs `"hello"`, CRLF vs LF). It falls back to a repr of the exact texts instead of hiding the change. ([#233](https://github.com/KodYazicam/hookyard/pull/233), closes [#232](https://github.com/KodYazicam/hookyard/issues/232))

- A preset whose target URL cannot be parsed (`http://[::1`) reported a bare `Invalid IPv6 URL`, and an invalid port passed validation until the replay. Both are now `preset '<name>' target must be an http(s) URL`. ([#235](https://github.com/KodYazicam/hookyard/pull/235), closes [#234](https://github.com/KodYazicam/hookyard/issues/234))

- `$ref` resolution follows every valid local JSON Pointer now: array indexes (`#/.../oneOf/0`), percent-encoded tokens (`#/Foo%20Bar`), and the document root (`#`). The value they pointed at used to be silently lost. ([#237](https://github.com/KodYazicam/hookyard/pull/237), closes [#236](https://github.com/KodYazicam/hookyard/issues/236))

- The embedded share archive is located with two `str.find` calls instead of a lazy DOTALL regex that rescanned to the end of the input at every marker. A crafted snapshot froze the inspector (86 KB took 1.1 s, quadratic). A marker without a closing tag now says so instead of "no embedded archive". ([#239](https://github.com/KodYazicam/hookyard/pull/239), closes [#238](https://github.com/KodYazicam/hookyard/issues/238))

- A data-file conflict during `POST /api/bins/import` answered `400` because `DataFileConflictError` is a `ValueError`; it now answers the same JSON `500` as every other route. ([#241](https://github.com/KodYazicam/hookyard/pull/241), closes [#240](https://github.com/KodYazicam/hookyard/issues/240))

- After a save, the store recorded the identity of whatever the path pointed at, so a writer that replaced the file in that window (which includes the directory fsync) was recorded as the store's own and erased by the next save. `write_text_atomic` returns the identity it installed, captured from the temporary descriptor before the rename. ([#243](https://github.com/KodYazicam/hookyard/pull/243), closes [#242](https://github.com/KodYazicam/hookyard/issues/242))

- Copy as cURL truncated a body containing NUL, which no shell can pass in an argument, and a CR/LF header value split into extra headers. A NUL body is piped byte-exactly through `printf` into `--data-binary @-`, and CR/LF/NUL in header fields are flattened to spaces. ([#245](https://github.com/KodYazicam/hookyard/pull/245), closes [#244](https://github.com/KodYazicam/hookyard/issues/244))

## [1.12.3] - 2026-12-19

A data-file safety patch. A writer that replaces the data file while another process loads or saves it is no longer silently erased.

Related: [#227 - fix: keep data-file conflict checks consistent across load and save](https://github.com/KodYazicam/hookyard/pull/227).

### Fixed

- Loading a data file reads it through one descriptor and records the identity of exactly that content, retrying while the path already points at a newer file. A writer that replaced the file mid-read was recorded as loaded and its change erased by the next save. A file that keeps changing while it is loaded reports `it keeps changing; retry when no other writer is active` instead of being half-loaded. ([#227](https://github.com/KodYazicam/hookyard/pull/227), closes [#226](https://github.com/KodYazicam/hookyard/issues/226))
- Saving serializes its snapshot before checking the file's identity, so a concurrent save during serialization raises `DataFileConflictError` instead of overwriting the other writer's change. ([#227](https://github.com/KodYazicam/hookyard/pull/227), closes [#226](https://github.com/KodYazicam/hookyard/issues/226))

## [1.12.2] - 2026-12-19

A tool-error patch. An MCP argument that UTF-8 cannot encode is named in a normal error instead of escaping as a codec traceback.

Related: [#225 - fix: report unencodable MCP arguments instead of crashing](https://github.com/KodYazicam/hookyard/pull/225).

### Fixed

- `hookyard mcp` tools report a bin id, request id, filter, or target that UTF-8 cannot encode (a lone surrogate from JSON text) as `… is not valid UTF-8 text` instead of raising `UnicodeEncodeError` from `urllib.parse.quote`. ([#225](https://github.com/KodYazicam/hookyard/pull/225), closes [#224](https://github.com/KodYazicam/hookyard/issues/224))

## [1.12.1] - 2026-12-19

A capture-safety patch. An acknowledged webhook is no longer discarded by retention, and `hookyard tail` reports an unencodable filter instead of tracing back.

Related: [#221 - fix: keep the bin a capture just landed in when pruning](https://github.com/KodYazicam/hookyard/pull/221), [#223 - fix: report an unencodable tail filter instead of crashing](https://github.com/KodYazicam/hookyard/pull/223).

### Fixed

- Count-based retention no longer prunes the bin that just received a capture. With every `--max-bins` slot taken by pinned bins, the catch URL answered `200` with the record id and removed the bin in the same call, so the id answered `404`. The cap now yields to the accepted capture and is applied again on the next capture, prune, or restart. ([#221](https://github.com/KodYazicam/hookyard/pull/221), closes [#220](https://github.com/KodYazicam/hookyard/issues/220))
- `hookyard tail` reports a bin id, `--q`, or `--method` that UTF-8 cannot encode (a lone surrogate from argv or JSON) as `error: … is not valid UTF-8 text` with exit `1`, instead of raising `UnicodeEncodeError` from `urllib.parse.quote`. ([#223](https://github.com/KodYazicam/hookyard/pull/223), closes [#222](https://github.com/KodYazicam/hookyard/issues/222))

## [1.12.0] - 2026-12-19

A sharing release. A static HTML snapshot is now round-trip: it embeds the same versioned archive as `hookyard export`, so one file reads in a browser and loads back into an inspector.

Related: [#218 - feat: make share snapshots importable again](https://github.com/KodYazicam/hookyard/pull/218).

### Added

- Share snapshots embed their archive as inert JSON (`<script type="application/json" id="hookyard-archive">`), redacted exactly like the page. `hookyard import demo.html` and the UI's Import dialog (now accepting `.html`) load it back into a bin, and `POST /api/bins/import` accepts the snapshot as text. Every `<` is stored as `\u003c`, so a captured body containing `</script>` cannot end the block early. ([#218](https://github.com/KodYazicam/hookyard/pull/218), closes [#217](https://github.com/KodYazicam/hookyard/issues/217))

### Changed

- The Svix and Stripe test fixtures are built at runtime instead of being hardcoded `whsec_…` literals, which secret scanning flags as a Stripe signing secret. No behavior change. ([#219](https://github.com/KodYazicam/hookyard/pull/219))

## [1.11.2] - 2026-12-19

A browser-hardening patch. The inspector's pages can no longer be embedded by another site, so its one-click controls cannot be clickjacked.

Related: [#216 - fix: stop another page from framing the inspector](https://github.com/KodYazicam/hookyard/pull/216).

### Fixed

- Every non-static response now sends `X-Frame-Options: DENY` next to `no-store`, `no-referrer`, and `nosniff`. A tokenless inspector accepts a request framed by another page (the iframe carries `Host: 127.0.0.1`), which let an attacker overlay the real UI and steer clicks into mutations such as removing a bin or replaying. ([#216](https://github.com/KodYazicam/hookyard/pull/216), closes [#215](https://github.com/KodYazicam/hookyard/issues/215))

## [1.11.1] - 2026-12-19

A data-file safety patch. A stale in-memory snapshot no longer erases a change another process made to the same data file: the inspector, the offline commands, and the MCP archive tools now fail loudly instead of silently losing the other writer's work.

Related: [#214 - fix: refuse to overwrite a data file changed by another writer](https://github.com/KodYazicam/hookyard/pull/214).

### Fixed

- The inspector rewrites the whole data file on every capture from its in-memory snapshot, so any other writer - a second inspector, `hookyard pin/import/prune/purge`, or an MCP archive tool pointed at the same `HOOKYARD_DATA_FILE` - was silently erased by the next save. `JsonFileStore` now records the on-disk identity (inode, `mtime_ns`, size) of the file it last read or wrote and refuses to save when it changed: the API answers a JSON `500` (reads keep working), and restarting the inspector reloads the file. Offline commands print the message and exit non-zero. The new `DataFileConflictError` is a `ValueError`, so existing error handling still catches it. ([#214](https://github.com/KodYazicam/hookyard/pull/214), closes [#213](https://github.com/KodYazicam/hookyard/issues/213))

## [1.11.0] - 2026-12-19

A Host-header hardening release. Without a token, the UI, API, and live feed now refuse public hostnames, so a DNS-rebinding page can no longer read captured webhooks. A new `--allow-host` explicitly trusts a tunnel or reverse-proxy domain.

Related: [#212 - fix: refuse foreign Host headers on tokenless UI/API/feed](https://github.com/KodYazicam/hookyard/pull/212).

### Added

- `--allow-host HOST` (repeatable) and `HOOKYARD_ALLOWED_HOSTS` trust extra hostnames for the tokenless UI/API, such as a tunnel or reverse-proxy domain. ([#212](https://github.com/KodYazicam/hookyard/pull/212), closes [#211](https://github.com/KodYazicam/hookyard/issues/211))

### Fixed

- A DNS-rebinding page could read the UI, `/api`, and the live feed: it reaches `127.0.0.1` with its own hostname in both `Host` and `Origin`, so the WebSocket origin check passed and same-origin API reads were readable. Without a token, those routes now only accept a local `Host` (localhost, a single-label or private-use name, or an IP literal) or a hostname trusted with `--allow-host`. Catch URLs, `/health`, and `/static` stay reachable from any host so vendors can post through a tunnel, and `--token` deployments are unchanged because the token already gates the data. ([#212](https://github.com/KodYazicam/hookyard/pull/212), closes [#211](https://github.com/KodYazicam/hookyard/issues/211))

## [1.10.2] - 2026-12-19

An OpenAPI matching patch. A concrete path now wins over a templated one, and local `$ref` chains are followed again, so a suggested replay target and example body belong to the operation that actually handled the capture.

Related: [#208 - fix: prefer the most specific OpenAPI path when matching captures](https://github.com/KodYazicam/hookyard/pull/208), [#210 - fix: follow chained local OpenAPI references](https://github.com/KodYazicam/hookyard/pull/210).

### Fixed

- `match_operation` returned the first operation whose template matched, so a spec that declared `/pets/{id}` before `/pets/mine` suggested the wrong replay target and operation id for `/pets/mine`. OpenAPI matches concrete paths before templated ones; between templates, the operation with fewer parameters (then more literal text) now wins, and ties keep document order. ([#208](https://github.com/KodYazicam/hookyard/pull/208), closes [#207](https://github.com/KodYazicam/hookyard/issues/207))

- A local `$ref` that pointed at another reference left path placeholders unfilled and dropped example bodies, because `_resolve` followed exactly one hop. The chain is now followed with cycle detection, and external references are still refused. ([#210](https://github.com/KodYazicam/hookyard/pull/210), closes [#209](https://github.com/KodYazicam/hookyard/issues/209))

## [1.10.1] - 2026-12-18

A response-hardening patch. Captured payloads and token-bearing pages are no longer cacheable, the UI stops leaking a `?token=` URL through `Referer`, and the auth cookie is marked `Secure` when the inspector is reached over HTTPS.

Related: [#206 - fix: keep sensitive responses uncached and the auth cookie HTTPS-only](https://github.com/KodYazicam/hookyard/pull/206).

### Fixed

- Every response except `/static/` now carries `Cache-Control: no-store`,
  `Referrer-Policy: no-referrer`, and `X-Content-Type-Options: nosniff`.
  A captured request (headers, body, and often live HMAC secrets) or a
  `401` page opened from `/?token=…` must not be stored by a browser or a
  proxy, and the token must not travel in a `Referer` header.
  ([#206](https://github.com/KodYazicam/hookyard/pull/206), closes
  [#202](https://github.com/KodYazicam/hookyard/issues/202))

- The `hookyard_token` cookie is set with `Secure` when the request is
  HTTPS (the usual tunnel setup), so a browser cannot replay it over plain
  HTTP to the same host. Local `http://127.0.0.1` still works without it.
  ([#206](https://github.com/KodYazicam/hookyard/pull/206), closes
  [#202](https://github.com/KodYazicam/hookyard/issues/202))

## [1.10.0] - 2026-12-18

An offline-CLI filtering minor. `hookyard tail` and the offline `hookyard list` can now narrow what they print with `--q` and `--method`, the same match as the UI search and the API. Four fixes come with it: the served OpenAPI document reports the real version with unique operation ids, an unrenderable validation error answers `422` instead of crashing the handler, a failed replay always releases its connection, and the WebSocket handshake log line redacts the token like the HTTP access log.

Related: [#194 - feat: filter tail and offline list output](https://github.com/KodYazicam/hookyard/pull/194), [#196 - fix: report the real version in the OpenAPI document](https://github.com/KodYazicam/hookyard/pull/196), [#192 - fix: answer 422 instead of 500 when the invalid input cannot be rendered](https://github.com/KodYazicam/hookyard/pull/192), [#190 - fix: release the replay connection on every failure path](https://github.com/KodYazicam/hookyard/pull/190), [#200 - fix: redact the token from the WebSocket handshake log](https://github.com/KodYazicam/hookyard/pull/200).

### Added

- `hookyard tail` and the offline `hookyard list` accept `--q TEXT` and
  `--method METHOD`, the same filters as the UI search and the API: text is
  matched case-insensitively against path, query string, body, and headers.
  ([#194](https://github.com/KodYazicam/hookyard/pull/194), closes
  [#193](https://github.com/KodYazicam/hookyard/issues/193))

### Fixed

- The WebSocket handshake log line is redacted like the HTTP access log:
  uvicorn prints `"WebSocket /ws?token=…" [accepted]` on `uvicorn.error`,
  which did not carry the token filter, so opening the UI with `?token=`
  wrote the secret to the terminal, a log file, or Docker logs.
  ([#200](https://github.com/KodYazicam/hookyard/pull/200), closes
  [#199](https://github.com/KodYazicam/hookyard/issues/199))

- The OpenAPI document served at `/openapi.json` reports the real package
  version instead of the `0.1.0` placeholder, and every operation id in it is
  unique (the wildcard catch routes are no longer expanded into seven
  identically named operations per path).
  ([#196](https://github.com/KodYazicam/hookyard/pull/196), closes
  [#195](https://github.com/KodYazicam/hookyard/issues/195))

- A validation error that echoes input JSON cannot render answers `422`
  instead of `500`: an escaped lone surrogate, a non-finite number
  (`json.loads` accepts `NaN` and `Infinity`), or a raw body that is not UTF-8
  bytes no longer crashes the error handler.
  ([#192](https://github.com/KodYazicam/hookyard/pull/192), closes
  [#191](https://github.com/KodYazicam/hookyard/issues/191))

- A failed replay always releases its connection: a timeout the platform
  cannot represent is rejected before a socket is created, an error response
  is closed even when its body was not read to the end, and a stalled or reset
  error body becomes a normal failed-replay result instead of an escaping
  `TimeoutError`.
  ([#190](https://github.com/KodYazicam/hookyard/pull/190), closes
  [#189](https://github.com/KodYazicam/hookyard/issues/189))

## [1.9.0] - 2026-12-17

An offline-CLI diff minor. Two stored requests can now be compared from the terminal with `hookyard diff`, without starting the inspector or writing the data file. Two terminal fixes come with it: a timeout the platform cannot represent is reported as a failed replay or a `TailError` instead of an uncaught `OverflowError`, and CLI output that UTF-8 cannot encode is replaced instead of crashing with `UnicodeEncodeError`.

Related: [#188 - feat: diff two stored requests from the CLI](https://github.com/KodYazicam/hookyard/pull/188), [#186 - fix: report an unrepresentable timeout or tail interval cleanly](https://github.com/KodYazicam/hookyard/pull/186), [#184 - fix: keep CLI output printable when text is not UTF-8 encodable](https://github.com/KodYazicam/hookyard/pull/184).

### Added

- `hookyard diff <bin> <left> <right>` compares two stored requests from the
  terminal: changed scalar fields, header additions/removals/changes, and a
  unified body diff, or the API document with `--json`. Ids may be
  `latest`/`oldest` (an exact id wins) and the data file is never written.
  ([#188](https://github.com/KodYazicam/hookyard/pull/188), closes
  [#187](https://github.com/KodYazicam/hookyard/issues/187))

### Fixed

- A huge but finite `--timeout` (or `tail --interval`) is reported as a
  failed replay or a `TailError` instead of an uncaught `OverflowError` from
  the platform's `settimeout()`/`sleep()`.
  ([#186](https://github.com/KodYazicam/hookyard/pull/186), closes
  [#185](https://github.com/KodYazicam/hookyard/issues/185))

- Terminal output never crashes on text UTF-8 cannot encode: a lone surrogate
  from a data file, an OpenAPI document, or an undecodable file name is
  replaced instead of raising `UnicodeEncodeError`. `hookyard prune` used to
  rewrite the data file and then exit with a traceback while printing the
  removed bin id; `kodyaz openapi` and the `hookyard mcp` startup error had the
  same problem.
  ([#184](https://github.com/KodYazicam/hookyard/pull/184), closes
  [#183](https://github.com/KodYazicam/hookyard/issues/183))

## [1.8.0] - 2026-12-17

An offline-CLI minor. A data file can now be inspected and replayed without starting the inspector: `hookyard list` shows bins or one bin's newest requests, and `hookyard replay` re-sends one stored request through the existing SSRF-safe replay path. Three fixes come with it: an IPv6 host is bracketed in the startup banner, an OpenAPI path item written as `$ref` contributes its operations, and the new read commands exit quietly when their reader closes the pipe.

Related: [#178 - fix: bracket an IPv6 host in the startup banner](https://github.com/KodYazicam/hookyard/pull/178), [#179 - fix: resolve a path item $ref when extracting OpenAPI operations](https://github.com/KodYazicam/hookyard/pull/179), [#180 - feat: list a data file and replay one request from the CLI](https://github.com/KodYazicam/hookyard/pull/180), [#182 - fix: exit quietly when a CLI reader closes the pipe](https://github.com/KodYazicam/hookyard/pull/182).

### Added

- `hookyard list [bin]` shows the bins in a data file (request count, pin
  state, newest capture) or one bin's newest requests, and
  `hookyard replay <bin> <request> --to URL` re-sends one stored request with
  the same SSRF-safe replay as the inspector. `request` is an id or
  `latest`/`oldest` (an exact id wins); public targets need `--allow-remote`,
  metadata addresses stay blocked, and neither command writes the data file.
  ([#180](https://github.com/KodYazicam/hookyard/pull/180), closes
  [#177](https://github.com/KodYazicam/hookyard/issues/177))

### Fixed

- The startup banner brackets an IPv6 `--host` (`http://[::1]:4242`), so the
  printed UI and catch URLs are valid for a browser or curl instead of the
  unparsable `http://::1:4242`.
  ([#178](https://github.com/KodYazicam/hookyard/pull/178), closes
  [#175](https://github.com/KodYazicam/hookyard/issues/175))

- An OpenAPI path item written as a `$ref` (including 3.1
  `components.pathItems`) is resolved, so its operations are listed and can
  match a capture; sibling fields next to the reference win over the target.
  ([#179](https://github.com/KodYazicam/hookyard/pull/179), closes
  [#176](https://github.com/KodYazicam/hookyard/issues/176))

- `hookyard list` and `hookyard replay` exit quietly (status 0) when their
  reader closes the pipe (`| head`), like `hookyard tail` already did,
  instead of printing a `BrokenPipeError` traceback.
  ([#182](https://github.com/KodYazicam/hookyard/pull/182), closes
  [#181](https://github.com/KodYazicam/hookyard/issues/181))

## [1.7.2] - 2026-12-17

A robustness patch for small and hostile input. A WebSocket `Origin` with an
unparsable port is rejected like any other mismatch instead of raising inside
the feed handler, dot-segment ids (`.` / `..`) are refused everywhere an id
enters or leaves, and a token or signature secret that cannot be encoded as
UTF-8 is reported at startup with the option name instead of failing on every
request.

Related: [#174 - fix: reject dot-segment ids and unencodable config text](https://github.com/KodYazicam/hookyard/pull/174).

### Fixed

- A WebSocket `Origin` carrying an unparsable port (`http://host:99999` or
  `http://host:notaport`) is rejected like any other mismatched origin
  instead of raising `ValueError` inside the feed handler and logging a
  traceback.
  ([#174](https://github.com/KodYazicam/hookyard/pull/174))

- A bin or request id spelled `.` or `..` is refused by archive import,
  bin creation, and the catch route. Clients remove RFC 3986 dot segments
  before sending a request, so such an id could be imported but never
  fetched again at its own URL.
  ([#174](https://github.com/KodYazicam/hookyard/pull/174))

- A `--token` or signature secret that cannot be encoded as UTF-8 (a
  surrogate from an invalid byte in the environment) is reported at
  startup with the option name, instead of raising `UnicodeEncodeError` on
  every request or capture.
  ([#174](https://github.com/KodYazicam/hookyard/pull/174), closes
  [#173](https://github.com/KodYazicam/hookyard/issues/173))

**Full changelog:** [v1.7.1...v1.7.2](https://github.com/KodYazicam/hookyard/compare/v1.7.1...v1.7.2)

## [1.7.1] - 2026-12-17

A correctness patch for the live feed and the HTTP API. A broadcast is now
serialized once for every connected client instead of once per client, origin
checks accept the same origin with or without a default port, a non-text
client frame is ignored instead of breaking the feed, large API reads run off
the event loop so a full bin cannot stall captures or `/health`, and
`hookyard tail` stops reprinting requests that are still inside the newest-N
window.

Related: [#166 - fix: stop reprinting requests that leave the tail window](https://github.com/KodYazicam/hookyard/pull/166), [#168 - fix: keep large API reads off the event loop](https://github.com/KodYazicam/hookyard/pull/168), [#170 - fix: match origins by host and port and ignore non-text feed frames](https://github.com/KodYazicam/hookyard/pull/170), [#172 - fix: serialize a live-feed broadcast once for all clients](https://github.com/KodYazicam/hookyard/pull/172).

### Fixed

- A live-feed broadcast is serialized once for every connected client instead
  of once per client, and a record carrying a lone surrogate no longer drops
  every WebSocket: the frame is ASCII-escaped like every other stored text,
  so the feed keeps working for imported or hand-edited records.
  ([#172](https://github.com/KodYazicam/hookyard/pull/172), closes
  [#171](https://github.com/KodYazicam/hookyard/issues/171))

- The live feed accepts the same origin spelled with or without a default
  port (`https://example.com` vs `X-Forwarded-Host: example.com:443`), which
  a reverse proxy may send either way, while still rejecting a page on a
  different port. A client frame that is not text (binary, or a JSON object)
  is ignored instead of raising `KeyError` and logging a traceback.
  ([#170](https://github.com/KodYazicam/hookyard/pull/170), closes
  [#169](https://github.com/KodYazicam/hookyard/issues/169))

- Large API reads run in the threadpool like captures and mutations:
  listing/searching a bin, reading one request (and pretty-printing it),
  diffing two, exporting an archive, and rendering a share snapshot now
  serialize their response off the event loop. A full bin can no longer
  stall captures, `/health`, or the live feed while it is read.
  ([#168](https://github.com/KodYazicam/hookyard/pull/168), closes
  [#167](https://github.com/KodYazicam/hookyard/issues/167))

- `hookyard tail` no longer reprints requests it has already shown once a bin
  reaches the API's newest-N window: the id window dropped the newest
  remembered id (still visible) instead of the oldest one that left, so every
  new request pushed another old one back into "new". Ids are now kept only
  while they are inside the latest poll's window, which also stays correct
  when a request is deleted from the middle of a bin.
  ([#166](https://github.com/KodYazicam/hookyard/pull/166), closes
  [#165](https://github.com/KodYazicam/hookyard/issues/165))

**Full changelog:** [v1.7.0...v1.7.1](https://github.com/KodYazicam/hookyard/compare/v1.7.0...v1.7.1)

## [1.7.0] - 2026-12-17

A feature and hardening minor for the inspector. Svix / Standard Webhooks
signatures are now verified on capture and can be re-signed on replay, so a
receiver can trust a replayed request the same way it trusts the original;
the archive importer refuses request ids it could never serve; and a batch of
edge-case fixes hardens data-file loading, OpenAPI 3.1 and JSON parsing,
access-log redaction, replay hostname errors, and captured path handling.

Related: [#150 - feat: verify and sign Svix webhooks](https://github.com/KodYazicam/hookyard/pull/150), [#152 - fix: keep the URL path when a path query parameter is present](https://github.com/KodYazicam/hookyard/pull/152), [#154 - fix: handle JSON the parser accepts but cannot analyze](https://github.com/KodYazicam/hookyard/pull/154), [#156 - fix: report hostnames the resolver rejects](https://github.com/KodYazicam/hookyard/pull/156), [#158 - fix: redact encoded token names from the access log](https://github.com/KodYazicam/hookyard/pull/158), [#160 - fix: accept union types and surrogate examples in OpenAPI](https://github.com/KodYazicam/hookyard/pull/160), [#162 - fix: do not truncate bins when loading a data file](https://github.com/KodYazicam/hookyard/pull/162), [#164 - fix: reject archive request ids that cannot be addressed](https://github.com/KodYazicam/hookyard/pull/164).

### Added

- Svix / Standard Webhooks signatures are verified and can be re-signed on
  replay: `--svix-secret` (or `HOOKYARD_SVIX_SECRET`) checks `Svix-Id`,
  `Svix-Timestamp`, and `Svix-Signature` (the `Webhook-*` aliases work too),
  and a replay preset with `"sign": "svix"` sends fresh headers.
  ([#150](https://github.com/KodYazicam/hookyard/pull/150), closes
  [#149](https://github.com/KodYazicam/hookyard/issues/149))

### Fixed

- Archive import rejects a request id that could never be addressed: ids
  must be URL-safe path segments and must not be one of the reserved static
  route names (`diff`, `export`, `pin`, `share`).
  ([#164](https://github.com/KodYazicam/hookyard/pull/164), closes
  [#163](https://github.com/KodYazicam/hookyard/issues/163))

- Opening a data file no longer truncates every bin to the store's current
  per-bin limit; the next save used to persist that loss. A bin whose value
  is not a list is now reported instead of being silently erased.
  ([#162](https://github.com/KodYazicam/hookyard/pull/162), closes
  [#161](https://github.com/KodYazicam/hookyard/issues/161))

- An OpenAPI 3.1 `type` union (`["string", "null"]`) no longer crashes
  startup: the first non-`null` member is used for the example. A
  path-parameter example containing a lone surrogate is percent-encoded with
  replacement instead of raising `UnicodeEncodeError`.
  ([#160](https://github.com/KodYazicam/hookyard/pull/160), closes
  [#159](https://github.com/KodYazicam/hookyard/issues/159))

- The access log redacts a token query parameter whose name is
  percent-encoded (`?%74oken=…`) or cased differently, matching what the
  server actually authenticates instead of only the literal `token=` text.
  ([#158](https://github.com/KodYazicam/hookyard/pull/158), closes
  [#157](https://github.com/KodYazicam/hookyard/issues/157))

- Replay reports an unresolvable hostname instead of returning a 500 when
  `getaddrinfo` rejects it with `UnicodeError` (an empty or over-long label, a
  surrogate). The attempt now comes back as a normal `{"ok": false}` replay
  failure and is audited with status 0.
  ([#156](https://github.com/KodYazicam/hookyard/pull/156), closes
  [#155](https://github.com/KodYazicam/hookyard/issues/155))

- JSON the standard parser accepts but cannot analyze no longer crashes:
  a capture with an oversized integer answers normally instead of a 500
  after storing it, request diffs fall back to a text diff, and the archive,
  data-file, OpenAPI, and preset loaders report a clean error instead of a
  traceback. A deeply nested OpenAPI example is skipped instead of killing
  startup.
  ([#154](https://github.com/KodYazicam/hookyard/pull/154), closes
  [#153](https://github.com/KodYazicam/hookyard/issues/153))

- A `?path=` query parameter no longer replaces the captured request path.
  The catch handler declared `path` in its signature, so on `/b/{bin_id}`
  FastAPI bound it as a query parameter and stored `//admin` instead of `/`.
  The path now comes from the matched route.
  ([#152](https://github.com/KodYazicam/hookyard/pull/152), closes
  [#151](https://github.com/KodYazicam/hookyard/issues/151))

**Full changelog:** [v1.6.0...v1.7.0](https://github.com/KodYazicam/hookyard/compare/v1.6.0...v1.7.0)

## [1.6.0] - 2026-12-17

A feature and security release for the inspector. A bin can now be removed
entirely - together with its pin - from the API, the UI, MCP, and the CLI;
request search also matches the query string; API mutations no longer rewrite
and fsync the data file on the event loop; the uvicorn access log redacts the
`--token` query value; a crafted HTTP method stays one argument in the
generated cURL command; `hookyard tail` escapes terminal control characters;
and the UI stops reconnecting to a live feed the server rejected.

Related: [#136 - fix: keep API mutations off the event loop](https://github.com/KodYazicam/hookyard/pull/136), [#138 - feat: remove a bin and its pin entirely](https://github.com/KodYazicam/hookyard/pull/138), [#140 - fix: redact the token from the access log](https://github.com/KodYazicam/hookyard/pull/140), [#142 - fix: keep a crafted method inside the curl command](https://github.com/KodYazicam/hookyard/pull/142), [#144 - fix: escape terminal controls in tail output](https://github.com/KodYazicam/hookyard/pull/144), [#146 - fix: stop reconnecting to a rejected live feed](https://github.com/KodYazicam/hookyard/pull/146), [#148 - feat: include the query string in request search](https://github.com/KodYazicam/hookyard/pull/148).

### Added

- Bins can be removed entirely, not just cleared:
  `DELETE /api/bins/{id}?purge=true`, the UI **Remove** button, MCP
  `purge_bin`, and `hookyard purge <bin>` delete the bin and its pin while
  plain `DELETE` keeps the documented clear behaviour.
  ([#138](https://github.com/KodYazicam/hookyard/pull/138), closes
  [#137](https://github.com/KodYazicam/hookyard/issues/137))
- The `q` search filter also matches the request query string, so a value
  that only appears in `?order_id=123` can be found from the UI, the HTTP API,
  and MCP `list_requests`.
  ([#148](https://github.com/KodYazicam/hookyard/pull/148), closes
  [#147](https://github.com/KodYazicam/hookyard/issues/147))

### Fixed

- The UI stops reconnecting to a rejected live feed. A handshake rejected for
  a bad token is an HTTP 403, which the browser reports as close code 1006
  (not 1008), so the page retried forever and never said why. It now probes
  the API once on an abnormal close and shows `feed rejected (check token)`
  after a 401; a real outage still reconnects with backoff.
  ([#146](https://github.com/KodYazicam/hookyard/pull/146), closes
  [#145](https://github.com/KodYazicam/hookyard/issues/145))
- `hookyard tail` escapes terminal control characters in captured values
  (`\x1b`, `\r`, `\x07`, C1 controls) instead of writing them to the terminal,
  so a webhook sender cannot recolor, overwrite, or hide the operator's
  output. Newline and tab are kept, ordinary Unicode is unchanged, and
  `--json` output is untouched.
  ([#144](https://github.com/KodYazicam/hookyard/pull/144), closes
  [#143](https://github.com/KodYazicam/hookyard/issues/143))
- The generated cURL command quotes the captured HTTP method. A record with a
  crafted method (from an imported archive, a hand-edited data file, or the
  library API) is no longer turned into shell syntax when the command is
  pasted. Archives also reject a method that is not an HTTP token.
  ([#142](https://github.com/KodYazicam/hookyard/pull/142), closes
  [#141](https://github.com/KodYazicam/hookyard/issues/141))
- The uvicorn access log redacts `?token=` values (`token=[redacted]`), so the
  `--token` secret no longer appears in the terminal, a log file, or container
  logs when the UI or API is opened with a token query string.
  ([#140](https://github.com/KodYazicam/hookyard/pull/140), closes
  [#139](https://github.com/KodYazicam/hookyard/issues/139))
- API mutations other than captures no longer rewrite and fsync the data file
  on the event loop. Creating a bin, importing an archive, pinning or
  unpinning, clearing, and deleting a request now run the blocking store call
  in the threadpool, like `store.add` already did, so a large data file cannot
  stall captures, `/health`, or the live feed.
  ([#136](https://github.com/KodYazicam/hookyard/pull/136), closes
  [#135](https://github.com/KodYazicam/hookyard/issues/135))

**Full changelog:** [v1.5.1...v1.6.0](https://github.com/KodYazicam/hookyard/compare/v1.5.1...v1.6.0)

## [1.5.1] - 2026-12-16

A reliability and security patch for the inspector's edges. The live feed
rejects cross-origin browsers, replay no longer hands captured credentials to
another origin, a malformed signature timestamp can no longer cost a capture,
the MCP and tail clients never forward the bearer token across origins, the
MCP server validates its URL and reports transport failures readably, Ctrl+C
exits quietly, the HTTPS replay test runs on Python 3.10 again, and the
version reported by `hookyard --version`, `kodyaz --version`, and the MCP
server matches the release.

Related: [#124 - fix: keep oversized signature timestamps from crashing capture](https://github.com/KodYazicam/hookyard/pull/124), [#126 - test: run the HTTPS replay connect test on Python 3.10](https://github.com/KodYazicam/hookyard/pull/126), [#128 - fix: keep the token on its origin in the MCP and tail clients](https://github.com/KodYazicam/hookyard/pull/128), [#130 - fix: keep __version__ in sync with the released version](https://github.com/KodYazicam/hookyard/pull/130), [#132 - fix: keep replay credentials on their origin](https://github.com/KodYazicam/hookyard/pull/132), [#134 - fix: reject cross-origin live feed connections](https://github.com/KodYazicam/hookyard/pull/134).

### Fixed

- The live WebSocket feed rejects a browser `Origin` that does not match
  `Host` (or `X-Forwarded-Host` behind a reverse proxy). WebSockets bypass
  CORS, so a page on any other origin could previously open `/ws` and read
  every captured request. Non-browser clients that send no `Origin` still
  connect, and token auth is unchanged.
  ([#134](https://github.com/KodYazicam/hookyard/pull/134), closes
  [#133](https://github.com/KodYazicam/hookyard/issues/133))
- Replay no longer forwards captured credential headers (`Authorization`,
  `Cookie`, `X-Api-Key`, `X-Auth-Token`) to a redirect target on another
  origin. urllib copies every header into the redirected request, so a target
  on one localhost port could hand a webhook's credentials to a service on
  another. Same-origin redirects keep the headers, and every redirect still
  goes through the SSRF and metadata checks.
  ([#132](https://github.com/KodYazicam/hookyard/pull/132), closes
  [#131](https://github.com/KodYazicam/hookyard/issues/131))
- A Stripe or Slack signature header with a timestamp outside the float range
  (for example 400 digits) no longer crashes the catch endpoint and drops the
  webhook. The freshness check compares integers, so the capture is stored
  with `signatures: { "<provider>": false }` instead of failing with a `500`
  (`OverflowError: int too large to convert to float`).
  ([#124](https://github.com/KodYazicam/hookyard/pull/124), closes
  [#123](https://github.com/KodYazicam/hookyard/issues/123))
- `hookyard mcp` and `hookyard tail` no longer forward the bearer token when a
  response redirects to another origin. Both share an opener that follows a
  redirect only within the configured origin, because urllib copies the
  `Authorization` header into the redirected request. The opener is also
  proxy-free, so the token never reaches an environment proxy.
  ([#128](https://github.com/KodYazicam/hookyard/pull/128), closes
  [#127](https://github.com/KodYazicam/hookyard/issues/127))
- `hookyard mcp` rejects a `HOOKYARD_URL` with a non-numeric or out-of-range
  port at startup (like `hookyard tail`), and reports low-level client errors
  (a read timeout, a reset connection) as a readable `RuntimeError` instead of
  letting `OSError`/`HTTPException` escape from a tool call.
  ([#128](https://github.com/KodYazicam/hookyard/pull/128), closes
  [#127](https://github.com/KodYazicam/hookyard/issues/127))
- `hookyard mcp` exits quietly on Ctrl+C instead of printing a
  `KeyboardInterrupt` traceback.
  ([#128](https://github.com/KodYazicam/hookyard/pull/128), closes
  [#127](https://github.com/KodYazicam/hookyard/issues/127))
- `hookyard --version`, `kodyaz --version`, and the MCP server report the
  released version again: `hookyard.__version__` had stayed at 1.4.0 when
  v1.5.0 bumped only `pyproject.toml`. A test now keeps the two in sync, so
  the release workflow's pytest step fails before publishing a drifted
  version.
  ([#130](https://github.com/KodYazicam/hookyard/pull/130), closes
  [#129](https://github.com/KodYazicam/hookyard/issues/129))

### Tests

- The HTTPS replay connect test runs on Python 3.10 again: it patches the SSL
  context factory that every supported version uses, so the `test (3.10)` CI
  job is green instead of red since #120.
  ([#126](https://github.com/KodYazicam/hookyard/pull/126), closes
  [#125](https://github.com/KodYazicam/hookyard/issues/125))

**Full changelog:** [v1.5.0...v1.5.1](https://github.com/KodYazicam/hookyard/compare/v1.5.0...v1.5.1)

## [1.5.0] - 2026-12-16

A new terminal follower and five fixes: `hookyard tail` streams new requests
from a running inspector without a WebSocket client, a persisting store no
longer blocks reads and captures behind a whole-file write, and the API edges
around export, list limits, and Bearer auth are closed.

### Added

- `hookyard tail [bin]` follows a running inspector from the terminal by
  polling the token-protected API, with `--interval`, `--once`, `--body`, and
  `--json` output. It needs no data file and no WebSocket client, starts from
  "now", keeps only the ids inside the API window, and uses a proxy-free
  opener so a bearer token never goes to an environment proxy.
  ([#119](https://github.com/KodYazicam/hookyard/pull/119), closes
  [#118](https://github.com/KodYazicam/hookyard/issues/118))

### Fixed

- `hookyard tail` exits quietly (`0`) when its reader closes the pipe
  (`hookyard tail … | head`), like Ctrl+C, instead of printing a
  `BrokenPipeError` traceback and an "Exception ignored" shutdown message.
  ([#122](https://github.com/KodYazicam/hookyard/pull/122), closes
  [#121](https://github.com/KodYazicam/hookyard/issues/121))
- A persisting store no longer holds the store lock across the whole-file
  write (and fsync): reads and captures only wait for the short in-memory
  snapshot, while a separate write lock keeps the last-written snapshot the
  newest one. Captures also run the store write in a worker thread, so a
  large data file cannot stall the event loop or the live feed.
  ([#117](https://github.com/KodYazicam/hookyard/pull/117), closes
  [#116](https://github.com/KodYazicam/hookyard/issues/116))
- `GET /api/bins/{id}/export` returns `400` with the reason instead of `500`
  when a bin id cannot be represented in an archive (a bin created through the
  library or loaded from a hand-edited data file). URL-safe bins still export.
  ([#115](https://github.com/KodYazicam/hookyard/pull/115), closes
  [#114](https://github.com/KodYazicam/hookyard/issues/114))
- `MemoryStore.list` returns nothing for a zero or negative `limit`, with or
  without filters; it previously returned one matching record (or every record
  but the last, from the slice) depending on the arguments.
  ([#115](https://github.com/KodYazicam/hookyard/pull/115), closes
  [#114](https://github.com/KodYazicam/hookyard/issues/114))
- The `Authorization` scheme is matched case-insensitively (`bearer`,
  `BEARER`, and extra spaces all authenticate), as RFC 9110 requires. The
  credential itself is still compared in constant time, and a wrong scheme or
  token is still `401`.
  ([#115](https://github.com/KodYazicam/hookyard/pull/115), closes
  [#114](https://github.com/KodYazicam/hookyard/issues/114))
- The HTTPS replay connect path is covered end to end: a fake SSL context over
  a local plain-HTTP server asserts that the replay succeeds, the body
  round-trips, and `server_hostname` is the target host, so the
  `_check_hostname` regression (#112/#113) cannot slip through untested again.
  ([#120](https://github.com/KodYazicam/hookyard/pull/120))

### Pull requests

- [#115 - fix: close small API edges around export, list limits, and Bearer auth](https://github.com/KodYazicam/hookyard/pull/115)
- [#117 - fix: keep data-file writes off the store lock and event loop](https://github.com/KodYazicam/hookyard/pull/117)
- [#119 - feat: follow a running inspector from the terminal](https://github.com/KodYazicam/hookyard/pull/119)
- [#120 - test: cover the HTTPS replay connect path](https://github.com/KodYazicam/hookyard/pull/120)
- [#122 - fix: exit tail quietly when the reader closes the pipe](https://github.com/KodYazicam/hookyard/pull/122)

**Full changelog:** [v1.4.0...v1.5.0](https://github.com/KodYazicam/hookyard/compare/v1.4.0...v1.5.0)

## [1.4.0] - 2026-12-16

Bins can now be shared as self-contained snapshots, the live feed can no
longer stall a webhook acknowledgement, imports no longer trigger retention,
captured data is written privately and atomically, and HTTPS replay works
again - alongside search and validation fixes that keep the inspector
responsive and honest.

### Added

- `hookyard share`, `GET /api/bins/{id}/share`, and the UI **Share** button
  write a self-contained HTML snapshot of one bin: no server or JavaScript,
  escaped payloads, and credential headers redacted by default.
  `--include-sensitive` keeps the headers and `--limit N` shares only the
  newest N requests.
  ([#107](https://github.com/KodYazicam/hookyard/pull/107), closes
  [#106](https://github.com/KodYazicam/hookyard/issues/106))

### Fixed

- HTTPS replay no longer crashes with `AttributeError: '_PeerCheckedHTTPSHandler'
  object has no attribute '_check_hostname'`. The handler forwarded a kwarg that
  `HTTPSHandler` does not have on Python 3.10-3.12, so every `https://` target
  (UI, API, and MCP) failed before connecting; it now forwards only the SSL
  context.
  ([#113](https://github.com/KodYazicam/hookyard/pull/113))
- A stalled live-feed client can no longer hold up a webhook acknowledgement:
  WebSocket broadcasts run concurrently with a per-client timeout, and a
  client that times out or fails to send is dropped from the feed.
  ([#107](https://github.com/KodYazicam/hookyard/pull/107))
- Importing a bin archive no longer applies retention as a side effect. An
  import is not a capture: it keeps the imported bin and the existing ones,
  and the next capture, explicit prune, or data-file open enforces the limits.
  ([#109](https://github.com/KodYazicam/hookyard/pull/109), closes
  [#108](https://github.com/KodYazicam/hookyard/issues/108))
- A data-file record without a stored `size` whose body contains an unpaired
  surrogate is loaded (measured the same way as a new capture) instead of
  being silently dropped.
  ([#109](https://github.com/KodYazicam/hookyard/pull/109))
- Slack/Discord handshake detection accepts the JSON media type in any case
  (`Application/JSON; charset=utf-8`), not just a lowercase prefix.
  ([#111](https://github.com/KodYazicam/hookyard/pull/111), closes
  [#110](https://github.com/KodYazicam/hookyard/issues/110))
- `--hmac-header` is validated as an HTTP header name at startup instead of
  silently never matching.
  ([#111](https://github.com/KodYazicam/hookyard/pull/111), closes
  [#110](https://github.com/KodYazicam/hookyard/issues/110))
- Searching or reading a bin snapshots its records under the store lock and
  scans outside it, so a large payload search cannot block captures.
  ([#111](https://github.com/KodYazicam/hookyard/pull/111), closes
  [#110](https://github.com/KodYazicam/hookyard/issues/110))

### Security

- Data files and archives are written through a unique temporary file with
  owner-only permissions (`0600`) and an atomic replace. A permissive umask or
  a pre-created temp path can no longer expose captured payloads or redirect
  the write.
  ([#109](https://github.com/KodYazicam/hookyard/pull/109), closes
  [#108](https://github.com/KodYazicam/hookyard/issues/108))

### Pull requests

- [#107 - feat: share bins as static snapshots and bound live-feed sends](https://github.com/KodYazicam/hookyard/pull/107)
- [#109 - fix: keep data files private and imports intact](https://github.com/KodYazicam/hookyard/pull/109)
- [#111 - fix: keep searches off the store lock and validate header names](https://github.com/KodYazicam/hookyard/pull/111)
- [#113 - fix: forward only the SSL context when replaying HTTPS](https://github.com/KodYazicam/hookyard/pull/113)

**Full changelog:** [v1.3.0...v1.4.0](https://github.com/KodYazicam/hookyard/compare/v1.3.0...v1.4.0)

## [1.3.0] - 2026-12-16

Bins can now move between machines through the inspector itself, and
malformed or hostile input can no longer crash the API.

### Added

- `GET /api/bins/{id}/export` and `POST /api/bins/import` move a bin as a
  portable archive through the running inspector (no data-file access),
  with `?rename=true` to resolve a name conflict. The UI gains **Export**
  and **Import** actions built on them.
### Fixed

- Malformed input now fails cleanly instead of with a traceback or a 500: the
  main CLI reports an unreadable data file, a huge numeric `created_at` is
  skipped on data-file load (and rejected by archive import), deeply nested
  data-file/archive JSON reports an error, a malformed replay target returns
  the normal failed-replay result, a malformed `--openapi-base-url` exits `2`
  (a malformed server URL in a spec just yields no target), and overflowing
  retention numbers raise `ValueError`.
  ([#101](https://github.com/KodYazicam/hookyard/pull/101), closes
  [#100](https://github.com/KodYazicam/hookyard/issues/100))
- API responses no longer return 500 when a stored payload contains an
  unpaired surrogate (a hand-edited data file or an imported archive): only
  the characters UTF-8 cannot encode are replaced, everything else is sent
  unchanged.
  ([#103](https://github.com/KodYazicam/hookyard/pull/103), closes
  [#102](https://github.com/KodYazicam/hookyard/issues/102))

### Pull requests

- [#101 - fix: fail cleanly on malformed input instead of crashing](https://github.com/KodYazicam/hookyard/pull/101)
- [#103 - fix: keep unpaired surrogates from breaking API responses](https://github.com/KodYazicam/hookyard/pull/103)
- [#105 - feat: move bins through the inspector API and UI](https://github.com/KodYazicam/hookyard/pull/105)

**Full changelog:** [v1.2.0...v1.3.0](https://github.com/KodYazicam/hookyard/compare/v1.2.0...v1.3.0)

## [1.2.0] - 2026-12-16

A feature and hardening release: captured requests can be copied as cURL
commands, Slack URL verification works out of the box, the live UI is more
truthful, and replay can no longer be tricked into reaching cloud metadata
through IPv6 aliases.

### Added

- Slack Events API `url_verification` handshakes are answered with the
  challenge value (and still captured), so a request URL can be registered
  against a bin.
  ([#87](https://github.com/KodYazicam/hookyard/pull/87))
- A **Copy as cURL** action and `GET /api/bins/{id}/{req}/curl` endpoint that
  turn a captured request into a POSIX-quoted curl command with the captured
  method, end-to-end headers, and body; `redact=true` hides credential
  headers. The MCP `export_curl` tool exposes the same command to agents and
  redacts sensitive headers by default.
  ([#96](https://github.com/KodYazicam/hookyard/pull/96))

### Fixed

- The UI drops a request detail that resolves after the bin or selection
  changed, so replay, diff, and delete never act on the wrong bin.
- The UI pages through a bin with **Load more** (100 at a time, up to the
  500-request store cap) instead of hiding everything past the first page.
- The UI stops reconnecting the WebSocket after a `1008` policy rejection,
  shows the feed state (live / reconnecting / rejected), dates captures from
  other days, and asks before clearing a bin.
  ([#89](https://github.com/KodYazicam/hookyard/pull/89) covers the three UI
  fixes above)
- A captured request's `size` is the received byte count (binary bodies were
  measured after UTF-8 replacement), `new_record` tolerates lone surrogates
  and accepts an explicit size, and `MemoryStore.import_bin` refuses more
  records than the per-bin limit instead of silently truncating.
  ([#91](https://github.com/KodYazicam/hookyard/pull/91))
- Deeply nested JSON webhooks are captured and acknowledged instead of
  returning 500 from the `RecursionError` raised by the JSON scanner.
- A WebSocket client that fails on a binary frame (or any other receive
  error) is removed from the broadcast hub instead of lingering until the
  next send.
- OpenAPI version validation accepts only `3.0`/`3.1` with an optional patch
  number, so `3.10.0` or `3.1abc` no longer pass a prefix check.
- MCP archive tools report data-file `OSError`s (unreadable file, failed
  write) as clean errors, and HTTP error streams are closed after reading.
- `JsonFileStore` creates the data file's parent directory on the first write
  instead of when it is opened, so read-only commands leave no directories
  behind.
- Discord PING detection requires an integer `type`, so `{"type": true}` is
  captured like any other payload.
- `hookyard pin` and `--unpin` report whether the pin actually changed, and
  `kodyaz openapi --help` mentions YAML specs.
  ([#97](https://github.com/KodYazicam/hookyard/pull/97) covers the eight
  fixes above)
- A `--token` outside latin-1 (for example `şifre`) or with control characters
  no longer makes the UI return 500. The token is still accepted from the
  query string or `Authorization` header; it is only remembered in a cookie
  when it is a valid cookie value.
  ([#99](https://github.com/KodYazicam/hookyard/pull/99))

### Security

- Replay blocks well-known cloud metadata addresses in every mode, including
  the IPv6 IMDS endpoints `fd00:ec2::254` (AWS) and `fd20:ce::254` (GCP),
  Alibaba's `100.100.100.200`, Azure's `168.63.129.16`, and Oracle's
  `192.0.0.192`; several live in ULA, shared, or public space that replay may
  otherwise reach.
- IPv6 addresses carrying an IPv4 address through ISATAP (`…:0:5efe:V4`) or
  the NAT64 well-known prefix (`64:ff9b::/96`) are classified by the address
  they really reach, so metadata stays blocked through those aliases too.
  `64:ff9b:1::/48` is deliberately not parsed (RFC 8215).
  ([#95](https://github.com/KodYazicam/hookyard/pull/95) covers both replay
  hardening changes)

### Pull requests

- [#87 - feat: answer Slack URL verification challenges](https://github.com/KodYazicam/hookyard/pull/87)
- [#89 - fix: harden UI selection, paging, and live feed](https://github.com/KodYazicam/hookyard/pull/89)
- [#91 - fix: keep capture sizes and imports honest](https://github.com/KodYazicam/hookyard/pull/91)
- [#95 - fix: harden replay against IPv6 metadata aliases](https://github.com/KodYazicam/hookyard/pull/95)
- [#96 - feat: copy captured requests as curl commands](https://github.com/KodYazicam/hookyard/pull/96)
- [#97 - fix: close small robustness gaps](https://github.com/KodYazicam/hookyard/pull/97)
- [#99 - fix: keep exotic tokens out of the auth cookie](https://github.com/KodYazicam/hookyard/pull/99)

**Full changelog:** [v1.1.0...v1.2.0](https://github.com/KodYazicam/hookyard/compare/v1.1.0...v1.2.0)

## [1.1.0] - 2026-12-16

### Added

- `include_body=false` on `GET /api/bins/{id}` to omit request bodies from a
  listing; the UI and MCP `list_requests` use it so payloads are no longer
  transferred just to be discarded.
- MCP `diff_requests` and `list_replay_audit` tools to compare two captures
  and read the metadata-only replay audit from an agent.
- YAML OpenAPI specs for `--openapi` and `kodyaz openapi` (`.yaml`/`.yml`,
  via the optional `hookyard[yaml]` extra); JSON stays dependency-free.
- One-click copy for the catch URL, query strings in the request list and
  detail header, and a single-column layout on narrow screens in the browser
  UI.
- Local webhook inspector with a browser UI and WebSocket live feed.
- Search and method filters on `GET /api/bins/{id}`, with a debounced search
  box, method picker, and empty state in the UI.
- OpenAPI 3 JSON import (`--openapi`) that matches captured requests to
  operations, pre-fills replay targets in the UI, and exposes the match at
  `GET /api/bins/{id}/{req}/openapi`.
- Signed replay presets (`--replay-presets`) with GitHub, Stripe, Slack, and
  generic HMAC signing, a UI preset picker, and `GET /api/presets`.
- MCP tools `suggest_replay` and `list_presets`, `q`/`method` filters on
  `list_requests`, and opt-in `replay_request` via
  `HOOKYARD_MCP_ALLOW_REPLAY=1`.
- MCP `export_bin` and `import_bin` tools that share the CLI archive
  validation, atomic writes, and `rename` conflict handling; both require
  `HOOKYARD_DATA_FILE`.
- `kodyaz` umbrella CLI with `hookyard`, `mcp`, and `openapi` subcommands.
- Request diffing via `GET /api/bins/{id}/diff?left=…&right=…` and a compare
  picker in the detail pane (header and unified body diffs).
- Portable, versioned bin archives: `hookyard export <bin> -o file.json` and
  `hookyard import file.json [--rename]`, with schema validation, atomic
  writes, and conflict handling.
- Opt-in retention for captured bins: `--max-bins` / `HOOKYARD_MAX_BINS` and
  `--max-age-days` / `HOOKYARD_MAX_AGE_DAYS`, with atomic pruning at startup
  and after captures.
- `hookyard prune [--dry-run]` and MCP `prune_bins` for applying retention to
  an existing data file on demand, with atomic writes and removed-bin counts.
- Bin pinning: pinned bins survive `--max-bins` / `--max-age-days` retention
  and are persisted as a top-level `"pinned"` array in the data file. Exposed
  through `GET /api/bins`, `PUT /api/bins/{id}/pin`, the UI pin toggle,
  `hookyard pin <bin> [--unpin]`, and the MCP `pin_bin` tool; `hookyard prune`
  reports the pinned bins it keeps.
- GitHub, Stripe, Slack, Discord, and generic HMAC-SHA256 verification.
- Replay rate limiting (10 attempts per minute by default) with
  `--replay-rate-limit` / `HOOKYARD_REPLAY_RATE_LIMIT`, a shared sliding
  window, and `429` + `Retry-After` responses that never contact the target.
- Metadata-only replay audit trail on the `hookyard.audit` logger with a
  bounded in-memory ring buffer, exposed at `GET /api/replay-audit`; entries
  keep only time, bin id, target host, and result status.
- SSRF-safe replay with loopback/RFC1918 allow-list and metadata blocking.
- JSON file persistence, token auth for the UI and API, and Docker support.
- Read-only `hookyard mcp` server for MCP clients.
- MCP tools: `health`, `list_bins`, `list_requests`, and `get_request`.
- Optional `mcp` and `discord` extras for editable installs.
- `DELETE /api/bins/{id}/{req}` and a **Delete request** button in the detail
  pane to remove one captured request without clearing its bin; the bin and
  its pin stay.
- The bin field suggests existing bins, and the UI ships an inline favicon so
  a token-protected inspector no longer answers `/favicon.ico` with 401.

### Changed

- The tree is formatted with `ruff format` and linted with a pinned ruff
  configuration; CI runs `ruff check` and `ruff format --check` alongside the
  test matrix.
- Documentation now consistently mentions YAML OpenAPI support, and the pull
  request and bug report templates use this project's Python tooling instead
  of leftover Node/npm commands.

### Fixed

- Bin ids are validated with `fullmatch`, so a valid prefix followed by extra
  characters (for example a trailing newline) is rejected on the catch URL and
  on `POST /api/bins` instead of being stored.
- Replay now runs in a worker thread, so a slow target no longer stalls
  captures or the rest of the inspector, and response bodies are read with the
  64 KB cap instead of being buffered in full.
- `JsonFileStore` no longer rewrites the data file when a bin already exists or
  when clearing an unknown or empty bin, and the pin endpoint returns `404`
  instead of `500` if the bin disappears between the lookup and the pin.
- Request diffing falls back to a plain-text diff for deeply nested JSON
  bodies instead of raising `RecursionError`.
- The browser UI reconnects its WebSocket feed with backoff (and resyncs the
  list after a reconnect) instead of silently going stale, and failed loads,
  replays, diffs, pins, and clears now show an error message.
- Deleting an unknown bin no longer creates an empty bin in the store.
- WebSocket auth now reuses the HTTP cookie parsing, so quoted cookie values
  work on `/ws` too, and token comparisons are constant time.
- `--port` values outside `1..65535` are rejected at startup with a clear
  error instead of a uvicorn traceback (or a silently random port).
- MCP `list_requests` now forwards `limit` to the inspector instead of relying
  on the default page size.
- OpenAPI example bodies no longer drop a `$ref` reused by sibling properties.
- Webhook bodies are read with a streaming cap, so an oversized payload is
  rejected with `413` before it is buffered, and a rejected capture no longer
  creates an empty bin.
- `JsonFileStore` takes its snapshot and writes the temporary file under the
  same lock, so concurrent writers cannot replace the data file out of order;
  a failed write removes the temporary file.
- A data file that exists but is not valid JSON now fails loudly instead of
  being silently replaced by the next capture; individual invalid records are
  still skipped.
- Signature verification rejects non-ASCII signature headers instead of
  raising `TypeError`: a crafted `X-Hub-Signature-256` (or Stripe/Slack
  equivalent) of the expected length made the catch endpoint return 500 and
  lose the webhook.
- Replay decodes gzip and deflate response bodies (bounded to 64 KB) instead
  of showing compressed bytes as text; unsupported encodings and corrupt
  streams are returned unchanged.
- Replay accepts IPv6 loopback again: `::1`, `localhost` names that resolve to
  it, and `::ffff:127.0.0.1` were rejected because `ipaddress` classifies them
  as reserved. 6to4 and Teredo addresses are now classified by the IPv4
  address they embed, so cloud metadata stays blocked through transition
  mechanisms.
- Captured text that is not UTF-8 encodable (a lone surrogate in a hand-edited
  data file or archive) no longer crashes replay or request diffing, and
  `record_from_dict` no longer encodes a body that already carries a size.
- The UI clears the selection and detail pane when the active bin changes,
  instead of leaving the previous bin's request (and its replay, diff, and pin
  actions) open.
- The Docker image creates `/data` owned by the runtime uid `10001`, so a fresh
  named volume no longer makes the first capture fail with a permission error.
  A `.dockerignore` keeps local data files and caches out of the build context.
- `Hub.broadcast` walks a snapshot of its WebSocket clients, so a disconnect
  during an awaited send cannot skip the remaining clients.
- `HOOKYARD_URL` with a query string or fragment is rejected instead of
  producing broken API paths; archive and pin CLI commands report data-file
  I/O errors instead of a traceback; `POST /api/bins` rejects an explicitly
  empty id; `MemoryStore` rejects a non-positive limit.
- Archive import refuses an archive with more requests than a bin keeps
  instead of silently truncating it, and MCP replay waits 30 seconds for the
  inspector (which may use its full 10-second replay timeout) instead of 10.

### Security

- The MCP client ignores environment proxies for its loopback requests, so a
  configured `HTTP_PROXY` cannot receive the bearer token or captured payloads,
  and API responses are read with an 8 MiB cap instead of being buffered
  unbounded.
- Replay now validates the address of the socket it actually connected to, so a
  hostname that changes DNS answers between the check and the connection cannot
  reach blocked addresses; environment proxies are ignored for replay.
- Replay read timeouts, connection resets, and malformed responses return the
  documented generic failure instead of raising.
- Replay now re-validates every redirect target with the SSRF host checks before following it.
- Replay failures return a generic message instead of exposing internal exception details.

### Notes

- The MCP server is stdio-only, loopback-only, and never writes to the store.
- Sensitive headers are redacted by default; request bodies are truncated for
  agent context safety.
- No cloud service and no API keys are required.

## [1.0.0] - 2026-09-12

Initial release: local webhook inspector with GitHub/Stripe/Slack HMAC,
Discord PING ACK, localhost-only replay, optional JSON persistence, and
Docker Compose support.

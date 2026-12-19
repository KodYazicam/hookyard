"""Static, self-contained HTML snapshots of one bin.

A snapshot is meant to be attached to a bug report, sent to a teammate, or
opened from disk: no server, no JavaScript, no external assets. Everything is
escaped, credential headers are redacted by default, and the whole document
is written privately and atomically.
"""

from __future__ import annotations

import html
import json
from collections.abc import Iterable
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

from .archive import EMBED_SCRIPT_ID, ArchiveError, export_payload
from .atomic import write_text_atomic
from .curl import SENSITIVE_HEADERS
from .replay import pretty_json
from .store import RequestRecord

REDACTED = "[redacted]"

STYLE = """
:root {
  color-scheme: dark;
  --bg: #0d0d12; --panel: #16161f; --line: #2a2a3d; --text: #ececf1;
  --muted: #9b9bb0; --accent: #a78bfa; --ok: #34d399; --bad: #fb7185;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text);
  font: 14px/1.45 ui-sans-serif, system-ui, sans-serif; }
header { padding: 24px; border-bottom: 1px solid var(--line); background: #12121a; }
h1 { margin: 0; font-size: 20px; letter-spacing: .04em; }
h1 span { color: var(--muted); font-weight: 400; }
header p { margin: 6px 0 0; color: var(--muted); }
header code { color: var(--accent); }
.notice { max-width: 90ch; }
main { padding: 24px; display: grid; gap: 12px; }
.request { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; }
.request[open] { border-color: var(--accent); }
summary { cursor: pointer; padding: 12px 14px; display: flex; gap: 10px;
  align-items: baseline; flex-wrap: wrap; }
.raw summary { padding: 8px 0 4px; display: block; color: var(--muted); font-size: 12px; }
.method { font-weight: 700; color: var(--accent); }
.path { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; overflow-wrap: anywhere; }
.meta { color: var(--muted); font-size: 12px; margin-left: auto; }
.content { padding: 0 14px 14px; border-top: 1px solid var(--line); }
h2 { font-size: 13px; text-transform: uppercase; letter-spacing: .08em;
  color: var(--muted); margin: 16px 0 6px; }
table { width: 100%; border-collapse: collapse; }
th, td { text-align: left; vertical-align: top; padding: 3px 8px 3px 0;
  border-bottom: 1px solid var(--line); font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 12px; overflow-wrap: anywhere; }
th { color: var(--muted); width: 28%; font-weight: 600; }
pre { margin: 0; padding: 12px; background: #0f0f16; border: 1px solid var(--line);
  border-radius: 8px; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; }
.sig { display: inline-block; margin-right: 8px; font-size: 12px; }
.sig.ok { color: var(--ok); }
.sig.bad { color: var(--bad); }
.muted { color: var(--muted); }
footer { padding: 0 24px 24px; color: var(--muted); font-size: 12px; }
@media (max-width: 700px) { main, header { padding: 14px; } .meta { margin-left: 0; } }
""".strip()


def _text(value: object) -> str:
    """Make a value safe to encode as UTF-8 (records may carry surrogates)."""
    return str(value).encode("utf-8", errors="replace").decode("utf-8")


def _escape(value: object) -> str:
    return html.escape(_text(value), quote=True)


def _timestamp(created_at: float) -> str:
    try:
        moment = datetime.fromtimestamp(created_at, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return "unknown time"
    return moment.strftime("%Y-%m-%d %H:%M:%S UTC")


def _headers(record: RequestRecord, redact: bool) -> str:
    rows = []
    for key, value in record.headers.items():
        shown = REDACTED if redact and str(key).lower() in SENSITIVE_HEADERS else value
        rows.append(f"<tr><th>{_escape(key)}</th><td>{_escape(shown)}</td></tr>")
    if not rows:
        return '<p class="muted">No headers.</p>'
    return '<table class="headers"><tbody>' + "".join(rows) + "</tbody></table>"


def _body(record: RequestRecord) -> str:
    if not record.body:
        return '<p class="muted">Empty body.</p>'
    pretty = pretty_json(record.body)
    if pretty != record.body:
        return (
            '<p class="muted">JSON, pretty-printed for reading.</p>'
            f"<pre>{_escape(pretty)}</pre>"
            '<details class="raw"><summary>Raw body</summary>'
            f"<pre>{_escape(record.body)}</pre></details>"
        )
    return f"<pre>{_escape(record.body)}</pre>"


def _signatures(record: RequestRecord) -> str:
    if not record.signatures:
        return ""
    badges = "".join(
        f'<span class="sig {"ok" if valid else "bad"}">'
        f"{_escape(name)}: {'valid' if valid else 'invalid'}</span>"
        for name, valid in record.signatures.items()
    )
    return f'<p class="signatures">{badges}</p>'


def _redacted(records: Iterable[RequestRecord]) -> list[RequestRecord]:
    """The records a default snapshot shows: credential headers replaced."""
    return [
        replace(
            record,
            headers={
                key: REDACTED if str(key).lower() in SENSITIVE_HEADERS else value
                for key, value in record.headers.items()
            },
        )
        for record in records
    ]


def _archive_block(bin_id: str, records: list[RequestRecord]) -> str:
    """Embed this snapshot's archive as inert JSON so it can be imported again.

    The document is the same versioned payload as ``hookyard export``, so the
    existing import validates it unchanged. ``json.dumps`` is ASCII (a lone
    surrogate stays escaped), and every ``<`` becomes ``\\u003c``: a captured
    body containing ``</script>`` must not end the data block early.
    """
    try:
        payload = export_payload(bin_id, records)
    except ArchiveError:
        # A bin id from a hand-edited data file cannot form an archive; the
        # snapshot still renders, it is just not importable.
        return ""
    data = json.dumps(payload).replace("<", "\\u003c")
    return f'<script type="application/json" id="{EMBED_SCRIPT_ID}">{data}</script>'


def _request(record: RequestRecord, redact: bool) -> str:
    query = f"?{record.query}" if record.query else ""
    return f"""
<details class="request" id="req-{_escape(record.id)}">
  <summary>
    <span class="method">{_escape(record.method)}</span>
    <span class="path">{_escape(record.path)}{_escape(query)}</span>
    <span class="meta">{_escape(_timestamp(record.created_at))} · {_escape(record.size)} bytes
      · {_escape(record.remote or "unknown remote")}</span>
  </summary>
  <div class="content">
    <h2>Headers</h2>
    {_headers(record, redact)}
    <h2>Body</h2>
    {_body(record)}
    {_signatures(record)}
  </div>
</details>""".strip()


def render_share(
    bin_id: str,
    records: Iterable[RequestRecord],
    *,
    redact: bool = True,
    generated_at: str | None = None,
) -> str:
    """Render one bin as a standalone HTML document."""
    items = list(records)
    stamp = generated_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
    count = f"{len(items)} request" if len(items) == 1 else f"{len(items)} requests"
    redaction = (
        "Credential headers are redacted. Bodies and query strings are shown "
        "as captured and may still contain secrets."
        if redact
        else "Sensitive headers are included. Treat this file as a secret."
    )
    empty = '<p class="muted">This bin has no captured requests.</p>' if not items else ""
    requests = "\n".join(_request(record, redact) for record in items)
    embedded = _archive_block(bin_id, _redacted(items) if redact else items)
    reimport = (
        "It carries its archive: <code>hookyard import</code> reads this file back into a bin."
        if embedded
        else ""
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="generator" content="hookyard">
<title>hookyard share · {_escape(bin_id)}</title>
<style>
{STYLE}
</style>
</head>
<body>
<header>
  <h1>hookyard <span>shared bin</span></h1>
  <p><code>{_escape(bin_id)}</code> · {count} · generated {_escape(stamp)}</p>
  <p class="notice">{_escape(redaction)}</p>
</header>
<main>
{empty}
{requests}
</main>
<footer>Static snapshot from hookyard. Open it anywhere; nothing here runs or phones home.
{reimport}</footer>
{embedded}
</body>
</html>
"""


def write_share(
    path: str | Path,
    bin_id: str,
    records: Iterable[RequestRecord],
    *,
    redact: bool = True,
) -> None:
    """Write a snapshot privately and atomically (owner-only file mode)."""
    write_text_atomic(
        Path(path),
        render_share(bin_id, records, redact=redact),
        create_parents=False,
    )

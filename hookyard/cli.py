from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
import time
from typing import Any
from urllib.parse import urlsplit

from .audit import resolve_replay_rate_limit
from .logs import install_access_log_redaction
from .retention import describe_retention, prune_data_file, resolve_retention
from .store import MemoryStore, RequestRecord

# RFC 9110 field-name: an HTTP token.
HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hookyard",
        description="Local webhook inspector. Catch, inspect, verify, replay.",
        epilog=(
            "Commands: hookyard mcp, export, import, share, tail, list, replay, diff, "
            "prune, pin, purge. "
            'MCP server: hookyard mcp (install with: pip install "hookyard[mcp]")'
        ),
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=4242)
    parser.add_argument(
        "--github-secret",
        default=os.environ.get("HOOKYARD_GITHUB_SECRET", ""),
    )
    parser.add_argument(
        "--stripe-secret",
        default=os.environ.get("HOOKYARD_STRIPE_SECRET", ""),
    )
    parser.add_argument(
        "--slack-secret",
        default=os.environ.get("HOOKYARD_SLACK_SECRET", ""),
    )
    parser.add_argument(
        "--discord-public-key",
        default=os.environ.get("HOOKYARD_DISCORD_PUBLIC_KEY", ""),
    )
    parser.add_argument(
        "--svix-secret",
        default=os.environ.get("HOOKYARD_SVIX_SECRET", ""),
        help="Verify Svix / Standard Webhooks signatures (the whsec_… value).",
    )
    parser.add_argument(
        "--hmac-secret",
        default=os.environ.get("HOOKYARD_HMAC_SECRET", ""),
        help="Verify a raw HMAC-SHA256 signature (hex or base64) on any service.",
    )
    parser.add_argument(
        "--hmac-header",
        default=os.environ.get("HOOKYARD_HMAC_HEADER", "x-signature"),
        help=(
            "Header carrying the raw HMAC signature (default: x-signature; "
            "Shopify: x-shopify-hmac-sha256)."
        ),
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("HOOKYARD_TOKEN", ""),
        help="Protect the UI and /api with a bearer token (catch URLs /b/... stay public).",
    )
    parser.add_argument(
        "--allow-host",
        action="append",
        default=None,
        metavar="HOST",
        help=(
            "Trust this hostname for the UI/API without a token, for example a "
            "tunnel domain (repeatable; or HOOKYARD_ALLOWED_HOSTS)."
        ),
    )
    parser.add_argument(
        "--allow-remote-replay",
        action="store_true",
        help="Allow replaying captured requests to public hosts. Metadata IPs stay blocked.",
    )
    parser.add_argument(
        "--data-file",
        default=os.environ.get("HOOKYARD_DATA_FILE", ""),
        help="JSON file to persist captured requests (default: memory only).",
    )
    parser.add_argument(
        "--openapi",
        default=os.environ.get("HOOKYARD_OPENAPI", ""),
        help=("OpenAPI 3 JSON or YAML file used to suggest replay targets for captured requests."),
    )
    parser.add_argument(
        "--openapi-base-url",
        default=os.environ.get("HOOKYARD_OPENAPI_BASE_URL", ""),
        help=(
            "Override the OpenAPI server URL when suggesting replay targets "
            "(for example, a localhost service)."
        ),
    )
    parser.add_argument(
        "--replay-presets",
        default=os.environ.get("HOOKYARD_REPLAY_PRESETS", ""),
        help="JSON file with named replay targets and optional signing providers.",
    )
    parser.add_argument(
        "--replay-rate-limit",
        type=int,
        default=None,
        help="Max replay attempts per minute (or HOOKYARD_REPLAY_RATE_LIMIT; default: 10).",
    )
    parser.add_argument(
        "--max-bins",
        type=int,
        default=None,
        help="Keep at most N bins, removing the oldest first (or HOOKYARD_MAX_BINS).",
    )
    parser.add_argument(
        "--max-age-days",
        type=float,
        default=None,
        help="Remove bins older than N days by last capture (or HOOKYARD_MAX_AGE_DAYS).",
    )
    parser.add_argument("--version", action="store_true")
    return parser


def _retention_settings(args: argparse.Namespace) -> tuple[int | None, float | None]:
    return resolve_retention(args.max_bins, args.max_age_days)


def _allowed_hosts(args: argparse.Namespace) -> list[str]:
    """Explicit hostnames trusted for the UI/API without a token."""
    if args.allow_host is not None:
        return list(args.allow_host)
    raw = os.environ.get("HOOKYARD_ALLOWED_HOSTS", "")
    return [entry.strip() for entry in raw.split(",") if entry.strip()]


def _bin_count(count: int) -> str:
    return f"{count} bin" if count == 1 else f"{count} bins"


def _display_host(host: str) -> str:
    """Bracket an IPv6 literal so the printed URL can be pasted into a client."""
    return f"[{host}]" if ":" in host else host


def _err(message: object) -> None:
    """Print an error line that a UTF-8 terminal can always encode.

    Error text may embed a path or bin id that came from the filesystem
    (decoded with surrogateescape) or a hand-edited data file. Printing such a
    lone surrogate raises UnicodeEncodeError, which would hide the real error
    (or crash after the command already wrote its file).
    """
    print(f"error: {_one_line(message)}", file=sys.stderr)


def _archive_parser(command: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=f"hookyard {command}",
        description=(
            "Export one bin to a portable JSON archive."
            if command == "export"
            else "Import a portable JSON archive into the data file."
        ),
    )
    parser.add_argument(
        "--data-file",
        default=os.environ.get("HOOKYARD_DATA_FILE", ""),
        help="data file to read or write (or HOOKYARD_DATA_FILE)",
    )
    if command == "export":
        parser.add_argument("bin", help="bin id to export")
        parser.add_argument(
            "-o",
            "--output",
            required=True,
            help="path of the JSON archive to write",
        )
    else:
        parser.add_argument("archive", help="JSON archive to import")
        parser.add_argument(
            "--rename",
            action="store_true",
            help="import under a free bin name if this one already exists",
        )
    return parser


def _archive_command(command: str, argv: list[str]) -> int:
    args = _archive_parser(command).parse_args(argv)
    if not args.data_file:
        print(
            "error: a data file is required; pass --data-file or HOOKYARD_DATA_FILE",
            file=sys.stderr,
        )
        return 2

    from .archive import (
        ArchiveError,
        import_archive,
        load_archive,
        same_file,
        write_archive,
    )
    from .persist import JsonFileStore

    if command == "export":
        if same_file(args.output, args.data_file):
            _err("--output must not be the data file; choose another path")
            return 2
        try:
            store = JsonFileStore(args.data_file)
        except (OSError, ValueError) as error:
            _err(error)
            return 2
        if args.bin not in store.bins():
            _err(f"bin {args.bin!r} not found in {args.data_file}")
            return 1
        # One snapshot: a count read separately could belong to a moment
        # before a capture while the records below belong to after it,
        # silently dropping the oldest request from the archive.
        records = store.snapshot(args.bin)
        try:
            write_archive(args.output, args.bin, records)
        except ArchiveError as error:
            _err(error)
            return 2
        print(
            f"exported {_one_line(args.bin)} ({len(records)} requests) -> {_one_line(args.output)}"
        )
        return 0

    # Validate the whole archive before opening or creating the data file.
    try:
        loaded = load_archive(args.archive)
    except ArchiveError as error:
        _err(error)
        return 2
    try:
        store = JsonFileStore(args.data_file)
    except (OSError, ValueError) as error:
        # A data file that cannot be loaded is the same failure every other
        # command reports with 2; only the archive conflict below is 1.
        _err(error)
        return 2
    try:
        imported = import_archive(store, loaded, rename=args.rename)
    except OSError as error:
        _err(error)
        return 2
    except (ArchiveError, ValueError) as error:
        _err(error)
        return 1
    print(f"imported {imported} ({len(loaded.records)} requests)")
    return 0


def _share_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hookyard share",
        description="Write a static, self-contained HTML snapshot of one bin.",
    )
    parser.add_argument(
        "--data-file",
        default=os.environ.get("HOOKYARD_DATA_FILE", ""),
        help="data file holding the bin (or HOOKYARD_DATA_FILE)",
    )
    parser.add_argument("bin", help="bin id to share")
    parser.add_argument("-o", "--output", required=True, help="path of the HTML file to write")
    parser.add_argument(
        "--include-sensitive",
        action="store_true",
        help="keep credential headers instead of redacting them",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="share only the newest N requests (default: everything the store keeps)",
    )
    return parser


def _share_command(argv: list[str]) -> int:
    args = _share_parser().parse_args(argv)
    if not args.data_file:
        print(
            "error: a data file is required; pass --data-file or HOOKYARD_DATA_FILE",
            file=sys.stderr,
        )
        return 2
    if args.limit is not None and args.limit < 1:
        print("error: --limit must be >= 1", file=sys.stderr)
        return 2

    from .archive import same_file
    from .persist import JsonFileStore
    from .share import write_share

    if same_file(args.output, args.data_file):
        _err("--output must not be the data file; choose another path")
        return 2
    try:
        store = JsonFileStore(args.data_file)
    except (OSError, ValueError) as error:
        _err(error)
        return 2
    if args.bin not in store.bins():
        _err(f"bin {args.bin!r} not found in {args.data_file}")
        return 1
    # One snapshot, for the same reason as export: a count read separately
    # could drop the oldest request when a capture lands in between.
    records = store.snapshot(args.bin)
    if args.limit is not None:
        records = records[: args.limit]
    try:
        write_share(args.output, args.bin, records, redact=not args.include_sensitive)
    except OSError as error:
        _err(error)
        return 2
    count = f"{len(records)} request" if len(records) == 1 else f"{len(records)} requests"
    print(f"shared {_one_line(args.bin)} ({count}) -> {_one_line(args.output)}")
    return 0


def _tail_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hookyard tail",
        description="Follow a running inspector and print new requests.",
    )
    parser.add_argument("bin", nargs="?", default="demo", help="bin id to follow (default: demo)")
    parser.add_argument(
        "--url",
        default=os.environ.get("HOOKYARD_URL", "http://127.0.0.1:4242"),
        help="inspector base URL (or HOOKYARD_URL)",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("HOOKYARD_TOKEN", ""),
        help="bearer token when the inspector uses --token (or HOOKYARD_TOKEN)",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=1.0,
        help="poll interval in seconds (default: 1.0, minimum: 0.1)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="print requests that arrive in one poll, then exit",
    )
    parser.add_argument("--body", action="store_true", help="include request bodies")
    parser.add_argument(
        "--json",
        action="store_true",
        help="print one JSON object per request instead of a summary line",
    )
    parser.add_argument(
        "--q",
        default=None,
        help="only show requests matching this text (path, query, body, headers)",
    )
    parser.add_argument("--method", default=None, help="only show this HTTP method")
    return parser


def _tail_command(argv: list[str]) -> int:
    args = _tail_parser().parse_args(argv)
    from .tail import TailError, follow

    try:
        return follow(
            args.bin,
            url=args.url,
            token=args.token,
            interval=args.interval,
            once=args.once,
            include_body=args.body,
            as_json=args.json,
            q=args.q,
            method=args.method,
        )
    except TailError as error:
        _err(error)
        return 1
    except KeyboardInterrupt:
        return 0
    except BrokenPipeError:
        # The reader went away (hookyard tail | head): a normal way to stop a
        # stream.
        return _quiet_broken_pipe()


def _quiet_broken_pipe() -> int:
    """Exit 0 after a closed reader without a traceback.

    Point stdout at devnull first so the interpreter's final flush cannot
    print an "Exception ignored" message as well.
    """
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
    except OSError:
        return 0
    try:
        os.dup2(devnull, sys.stdout.fileno())
    except (AttributeError, OSError, ValueError):
        # A replaced or already-closed stdout has no usable descriptor; the
        # quiet exit is still the right outcome.
        pass
    finally:
        os.close(devnull)
    return 0


def _format_time(created_at: float) -> str:
    """Render a capture timestamp in local time, tolerating absurd values."""
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(created_at))
    except (OverflowError, OSError, ValueError):
        return "unknown time"


def _one_line(value: object) -> str:
    """Escape a captured value for a single terminal line."""
    from .tail import text_safe

    return text_safe(value).replace("\n", "\\n").replace("\t", "\\t")


def _resolve_request(store: MemoryStore, bin_id: str, spec: str) -> RequestRecord | None:
    """Resolve a request id, falling back to the latest/oldest keyword.

    An exact id always wins, so a request literally named ``latest`` stays
    addressable.
    """
    record = store.get(bin_id, spec)
    if record is not None or spec not in {"latest", "oldest"}:
        return record
    # One snapshot: a count read separately could drop the oldest row from
    # the list when a capture lands in between, resolving "oldest" to the
    # second-oldest request.
    rows = store.snapshot(bin_id)
    if not rows:
        return None
    # Do not assume file order: pick by capture time.
    if spec == "latest":
        return max(rows, key=lambda row: row.created_at)
    return min(rows, key=lambda row: row.created_at)


def _list_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hookyard list",
        description="List the bins in a data file, or the newest requests of one bin.",
    )
    parser.add_argument(
        "--data-file",
        default=os.environ.get("HOOKYARD_DATA_FILE", ""),
        help="data file to read (or HOOKYARD_DATA_FILE)",
    )
    parser.add_argument("bin", nargs="?", help="bin id; omit to list every bin")
    parser.add_argument(
        "--limit",
        type=int,
        default=20,
        help="max requests to show for one bin (default: 20)",
    )
    parser.add_argument("--body", action="store_true", help="include request bodies")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument(
        "--q",
        default=None,
        help="only show requests matching this text (path, query, body, headers)",
    )
    parser.add_argument("--method", default=None, help="only show this HTTP method")
    return parser


def _list_command(argv: list[str]) -> int:
    args = _list_parser().parse_args(argv)
    if not args.data_file:
        print(
            "error: a data file is required; pass --data-file or HOOKYARD_DATA_FILE",
            file=sys.stderr,
        )
        return 2
    if args.limit < 1:
        print("error: --limit must be >= 1", file=sys.stderr)
        return 2

    from .persist import JsonFileStore
    from .tail import text_safe

    try:
        store = JsonFileStore(args.data_file)
    except (OSError, ValueError) as error:
        _err(error)
        return 2

    if args.bin is None:
        summaries = []
        for bin_id in store.bins():
            count, last = store.stats(bin_id)
            summaries.append(
                {
                    "id": bin_id,
                    "requests": count,
                    "pinned": store.is_pinned(bin_id),
                    "last_request": last,
                }
            )
        if args.json:
            print(json.dumps({"bins": summaries}, indent=2))
            return 0
        width = max((len(entry["id"]) for entry in summaries), default=0)
        for entry in summaries:
            last = (
                _format_time(entry["last_request"])
                if entry["last_request"] is not None
                else "no requests"
            )
            pin = "pinned" if entry["pinned"] else "      "
            count = f"{entry['requests']} request" + ("" if entry["requests"] == 1 else "s")
            print(f"{_one_line(entry['id']):<{width}}  {count:>12}  {pin}  last {last}")
        return 0

    if args.bin not in store.bins():
        _err(f"bin {args.bin!r} not found in {args.data_file}")
        return 1
    records = store.list(
        args.bin,
        limit=args.limit,
        q=args.q,
        method=args.method,
    )
    if args.json:
        rows = []
        for record in records:
            data = record.to_dict()
            if not args.body:
                data.pop("body", None)
            rows.append(data)
        print(json.dumps({"bin": args.bin, "requests": rows}, indent=2))
        return 0

    for record in records:
        query = f"?{record.query}" if record.query else ""
        print(
            f"{_one_line(record.id)}  {_one_line(record.method):<7} "
            f"{_one_line(record.path)}{_one_line(query)}  "
            f"{_format_time(record.created_at)}  {record.size} B"
        )
        if args.body and record.body:
            print(text_safe(record.body))
    return 0


def _replay_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hookyard replay",
        description=(
            "Replay one stored request to a target URL. The target goes through the "
            "same SSRF checks as the inspector's replay."
        ),
    )
    parser.add_argument(
        "--data-file",
        default=os.environ.get("HOOKYARD_DATA_FILE", ""),
        help="data file holding the request (or HOOKYARD_DATA_FILE)",
    )
    parser.add_argument("bin", help="bin id")
    parser.add_argument("request", help="request id, or 'latest' / 'oldest'")
    parser.add_argument("--to", required=True, metavar="URL", help="http(s) target URL")
    parser.add_argument(
        "--allow-remote",
        action="store_true",
        help="allow public hosts (metadata addresses stay blocked)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="network timeout in seconds (default: 10)",
    )
    parser.add_argument("--json", action="store_true", help="print the full result as JSON")
    return parser


def _replay_command(argv: list[str]) -> int:
    args = _replay_parser().parse_args(argv)
    if not args.data_file:
        print(
            "error: a data file is required; pass --data-file or HOOKYARD_DATA_FILE",
            file=sys.stderr,
        )
        return 2
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        print("error: --timeout must be a positive number of seconds", file=sys.stderr)
        return 2
    try:
        parts = urlsplit(args.to)
        # Accessing .port validates a numeric, in-range port.
        _ = parts.port
    except ValueError:
        parts = None
    if parts is None or parts.scheme not in {"http", "https"} or not parts.netloc:
        print(f"error: --to must be an http(s) URL (got {args.to!r})", file=sys.stderr)
        return 2
    if parts.username or parts.password:
        print(
            "error: --to must not contain credentials; send them as headers instead",
            file=sys.stderr,
        )
        return 2

    from .persist import JsonFileStore
    from .replay import replay
    from .tail import text_safe

    try:
        store = JsonFileStore(args.data_file)
    except (OSError, ValueError) as error:
        _err(error)
        return 2
    if args.bin not in store.bins():
        _err(f"bin {args.bin!r} not found in {args.data_file}")
        return 1
    record = _resolve_request(store, args.bin, args.request)
    if record is None:
        print(
            f"error: request {args.request!r} not found in bin {args.bin!r}",
            file=sys.stderr,
        )
        return 1

    result = replay(
        record,
        args.to,
        timeout=args.timeout,
        allow_remote=args.allow_remote,
    )
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"{result.get('status') or 0}  {_one_line(args.to)}")
        body = result.get("body")
        if body:
            print()
            print(text_safe(body))
    return 0 if result.get("ok") else 1


def _diff_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hookyard diff",
        description="Compare two stored requests in one bin.",
    )
    parser.add_argument(
        "--data-file",
        default=os.environ.get("HOOKYARD_DATA_FILE", ""),
        help="data file holding the bin (or HOOKYARD_DATA_FILE)",
    )
    parser.add_argument("bin", help="bin id")
    parser.add_argument("left", help="request id, or 'latest' / 'oldest'")
    parser.add_argument("right", help="request id, or 'latest' / 'oldest'")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    return parser


def _print_diff(result: dict[str, Any]) -> None:
    """Print a diff document as a short, terminal-safe report."""
    left = result["left"]
    right = result["right"]
    for side, summary in (("left ", left), ("right", right)):
        print(
            f"{side} {_one_line(summary['method'])} {_one_line(summary['path'])}  "
            f"[{_one_line(summary['id'])}]  {summary['size']} B"
        )
    changes = result.get("changes") or {}
    if not changes:
        print("no differences")
        return
    for name in ("method", "path", "query", "content_type", "remote"):
        change = changes.get(name)
        if isinstance(change, dict):
            print(f"{name}: {_one_line(change['left'])!r} -> {_one_line(change['right'])!r}")
    headers = changes.get("headers")
    if isinstance(headers, dict):
        for key, value in (headers.get("added") or {}).items():
            print(f"header added: {_one_line(key)}: {_one_line(value)}")
        for key, value in (headers.get("removed") or {}).items():
            print(f"header removed: {_one_line(key)}: {_one_line(value)}")
        for key, change in (headers.get("changed") or {}).items():
            print(
                f"header changed: {_one_line(key)}: {_one_line(change['left'])} -> "
                f"{_one_line(change['right'])}"
            )
    body = changes.get("body")
    if isinstance(body, dict):
        print(f"body ({_one_line(body['left_format'])} -> {_one_line(body['right_format'])})")
        unified = body.get("unified") or ""
        if unified:
            from .tail import text_safe

            # Keep the diff readable: newlines stay, unencodable text does not.
            print(text_safe(unified))


def _diff_command(argv: list[str]) -> int:
    args = _diff_parser().parse_args(argv)
    if not args.data_file:
        print(
            "error: a data file is required; pass --data-file or HOOKYARD_DATA_FILE",
            file=sys.stderr,
        )
        return 2

    from .diff import diff_requests
    from .persist import JsonFileStore

    try:
        store = JsonFileStore(args.data_file)
    except (OSError, ValueError) as error:
        _err(error)
        return 2
    if args.bin not in store.bins():
        _err(f"bin {args.bin!r} not found in {args.data_file}")
        return 1
    left = _resolve_request(store, args.bin, args.left)
    if left is None:
        _err(f"request {args.left!r} not found in bin {args.bin!r}")
        return 1
    right = _resolve_request(store, args.bin, args.right)
    if right is None:
        _err(f"request {args.right!r} not found in bin {args.bin!r}")
        return 1

    result = diff_requests(left, right)
    if args.json:
        print(json.dumps(result, indent=2))
        return 0
    _print_diff(result)
    return 0


def _prune_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hookyard prune",
        description=("Apply the configured retention policy to a hookyard data file."),
    )
    parser.add_argument(
        "--data-file",
        default=os.environ.get("HOOKYARD_DATA_FILE", ""),
        help="data file to prune (or HOOKYARD_DATA_FILE)",
    )
    parser.add_argument(
        "--max-bins",
        type=int,
        default=None,
        help="keep at most N bins (or HOOKYARD_MAX_BINS)",
    )
    parser.add_argument(
        "--max-age-days",
        type=float,
        default=None,
        help="remove bins idle for N days (or HOOKYARD_MAX_AGE_DAYS)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="list bins that would be removed without writing",
    )
    return parser


def _prune_command(argv: list[str]) -> int:
    args = _prune_parser().parse_args(argv)
    if not args.data_file:
        print(
            "error: a data file is required; pass --data-file or HOOKYARD_DATA_FILE",
            file=sys.stderr,
        )
        return 2
    try:
        max_bins, max_age_days = _retention_settings(args)
        result = prune_data_file(
            args.data_file,
            max_bins=max_bins,
            max_age_days=max_age_days,
            dry_run=args.dry_run,
        )
    except (OSError, ValueError) as error:
        _err(error)
        return 2

    if not result["configured"]:
        print("retention is not configured; nothing to prune")
        return 0

    action = "would remove" if args.dry_run else "removed"
    removed = result["bins"]
    if removed:
        print(
            f"{action} {_bin_count(len(removed))}: "
            f"{', '.join(_one_line(bin_id) for bin_id in removed)}"
        )
    else:
        print(f"{action} 0 bins")
    if result["pinned"]:
        print(
            f"pinned (never pruned): {', '.join(_one_line(bin_id) for bin_id in result['pinned'])}"
        )
    return 0


def _pin_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hookyard pin",
        description="Pin a bin so the retention policy never removes it.",
    )
    parser.add_argument(
        "--data-file",
        default=os.environ.get("HOOKYARD_DATA_FILE", ""),
        help="data file holding the bin (or HOOKYARD_DATA_FILE)",
    )
    parser.add_argument("bin", help="bin id to pin")
    parser.add_argument(
        "--unpin",
        action="store_true",
        help="remove the pin instead of adding it",
    )
    return parser


def _pin_command(argv: list[str]) -> int:
    args = _pin_parser().parse_args(argv)
    if not args.data_file:
        print(
            "error: a data file is required; pass --data-file or HOOKYARD_DATA_FILE",
            file=sys.stderr,
        )
        return 2

    from .persist import JsonFileStore

    try:
        store = JsonFileStore(args.data_file)
    except (OSError, ValueError) as error:
        _err(error)
        return 2
    if args.bin not in store.bins():
        _err(f"bin {args.bin!r} not found in {args.data_file}")
        return 1
    try:
        name = _one_line(args.bin)
        if args.unpin:
            changed = store.unpin(args.bin)
            print(f"unpinned {name}" if changed else f"{name} was not pinned")
        else:
            changed = store.pin(args.bin)
            print(f"pinned {name}" if changed else f"{name} was already pinned")
    except (OSError, ValueError) as error:
        _err(error)
        return 2
    return 0


def _purge_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hookyard purge",
        description="Remove a bin and its pin from a data file.",
    )
    parser.add_argument(
        "--data-file",
        default=os.environ.get("HOOKYARD_DATA_FILE", ""),
        help="data file holding the bin (or HOOKYARD_DATA_FILE)",
    )
    parser.add_argument("bin", help="bin id to remove")
    return parser


def _purge_command(argv: list[str]) -> int:
    args = _purge_parser().parse_args(argv)
    if not args.data_file:
        print(
            "error: a data file is required; pass --data-file or HOOKYARD_DATA_FILE",
            file=sys.stderr,
        )
        return 2

    from .persist import JsonFileStore

    try:
        store = JsonFileStore(args.data_file)
    except (OSError, ValueError) as error:
        _err(error)
        return 2
    try:
        removed = store.remove_bin(args.bin)
    except (OSError, ValueError) as error:
        _err(error)
        return 2
    if not removed:
        _err(f"bin {args.bin!r} not found in {args.data_file}")
        return 1
    print(f"purged {_one_line(args.bin)}")
    return 0


def _unencodable_option(args: argparse.Namespace) -> str | None:
    """Return the first option value that cannot be encoded as UTF-8.

    A token or secret read from a file or a bad-locale environment may carry
    surrogates: Python decodes invalid bytes with ``surrogateescape``. Every
    comparison encodes the value as UTF-8, so rejecting it once at startup
    beats raising ``UnicodeEncodeError`` on every request or capture.
    """
    for flag, value in (
        ("--token", args.token),
        ("--github-secret", args.github_secret),
        ("--stripe-secret", args.stripe_secret),
        ("--slack-secret", args.slack_secret),
        ("--discord-public-key", args.discord_public_key),
        ("--svix-secret", args.svix_secret),
        ("--hmac-secret", args.hmac_secret),
    ):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            return flag
    return None


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    if raw and raw[0] == "mcp":
        from .mcp import main as mcp_main

        return mcp_main(raw[1:])
    if raw and raw[0] in {"export", "import"}:
        return _archive_command(raw[0], raw[1:])
    if raw and raw[0] == "share":
        return _share_command(raw[1:])
    if raw and raw[0] == "tail":
        return _tail_command(raw[1:])
    if raw and raw[0] in {"list", "replay", "diff"}:
        try:
            if raw[0] == "list":
                return _list_command(raw[1:])
            if raw[0] == "replay":
                return _replay_command(raw[1:])
            return _diff_command(raw[1:])
        except BrokenPipeError:
            # The reader closed the pipe (hookyard list | head): normal stop.
            return _quiet_broken_pipe()
    if raw and raw[0] == "prune":
        return _prune_command(raw[1:])
    if raw and raw[0] == "pin":
        return _pin_command(raw[1:])
    if raw and raw[0] == "purge":
        return _purge_command(raw[1:])

    parser = build_parser()
    args = parser.parse_args(argv)
    if args.version:
        from . import __version__

        print(__version__)
        return 0

    if not 1 <= args.port <= 65535:
        print(
            f"error: --port must be between 1 and 65535 (got {args.port})",
            file=sys.stderr,
        )
        return 2
    if not HEADER_NAME_RE.fullmatch(args.hmac_header):
        print(
            f"error: --hmac-header must be an HTTP header name (got {args.hmac_header!r})",
            file=sys.stderr,
        )
        return 2
    bad_option = _unencodable_option(args)
    if bad_option is not None:
        print(f"error: {bad_option} must be UTF-8 text", file=sys.stderr)
        return 2

    try:
        max_bins, max_age_days = _retention_settings(args)
        replay_rate_limit = resolve_replay_rate_limit(args.replay_rate_limit)
    except ValueError as error:
        _err(error)
        return 2

    secrets = {
        k: v
        for k, v in {
            "github": args.github_secret,
            "stripe": args.stripe_secret,
            "slack": args.slack_secret,
            "discord": args.discord_public_key,
            "svix": args.svix_secret,
            "hmac": args.hmac_secret,
        }.items()
        if v
    }

    from .app import create_app
    from .openapi import load_spec
    from .persist import JsonFileStore
    from .presets import load_presets
    from .store import MemoryStore

    openapi_base_url = args.openapi_base_url or None
    if openapi_base_url:
        try:
            base_parts = urlsplit(openapi_base_url)
            # urlsplit() accepts a non-numeric port; only .port raises.
            _ = base_parts.port
        except ValueError:
            base_parts = None
        if (
            base_parts is None
            or base_parts.scheme not in {"http", "https"}
            or not base_parts.netloc
        ):
            print(
                f"error: --openapi-base-url must be an http(s) URL (got {openapi_base_url!r})",
                file=sys.stderr,
            )
            return 2

    openapi_spec = None
    if args.openapi:
        try:
            openapi_spec = load_spec(args.openapi)
        except ValueError as error:
            _err(error)
            return 2

    replay_presets = []
    if args.replay_presets:
        try:
            replay_presets = load_presets(args.replay_presets)
        except ValueError as error:
            _err(error)
            return 2

    try:
        store = (
            JsonFileStore(
                args.data_file,
                max_bins=max_bins,
                max_age_days=max_age_days,
            )
            if args.data_file
            else MemoryStore(max_bins=max_bins, max_age_days=max_age_days)
        )
    except (OSError, ValueError) as error:
        _err(error)
        return 2
    token = args.token or None
    try:
        app = create_app(
            store=store,
            secrets=secrets,
            allow_remote_replay=args.allow_remote_replay,
            token=token,
            hmac_header=args.hmac_header,
            openapi_spec=openapi_spec,
            openapi_base_url=openapi_base_url,
            replay_presets=replay_presets,
            replay_rate_limit=replay_rate_limit,
            allowed_hosts=_allowed_hosts(args),
        )
    except ValueError as error:
        _err(error)
        return 2
    try:
        import uvicorn
    except ImportError:
        print(
            "uvicorn is required to run the server: pip install -e .  (from the hookyard clone)",
            file=sys.stderr,
        )
        return 1

    address = _one_line(f"{_display_host(args.host)}:{args.port}")
    print(f"hookyard  http://{address}")
    print(f"catch at  http://{address}/b/demo")
    if args.data_file:
        print(f"persist   {_one_line(args.data_file)}")
    if max_bins is not None or max_age_days is not None:
        print(f"retention {describe_retention(max_bins, max_age_days)}")
    if openapi_spec is not None:
        print(
            f"openapi   {_one_line(args.openapi)} ({len(app.state.openapi_operations)} operations)"
        )
    if replay_presets:
        print(f"presets   {_one_line(args.replay_presets)} ({len(replay_presets)} presets)")
    if token:
        print("ui auth   token required (Authorization: Bearer … or ?token=)")
    if args.host not in {"127.0.0.1", "localhost", "::1"}:
        print(
            "warning: bound on a public interface. "
            "Set --token so the UI cannot be read by the LAN. "
            "Replay still blocks metadata IPs.",
            file=sys.stderr,
        )
        if not token:
            print(
                "warning: no --token; anyone who can reach this port can inspect payloads.",
                file=sys.stderr,
            )
    if args.discord_public_key:
        try:
            import nacl.signing  # noqa: F401
        except ImportError:
            print(
                "warning: Discord public key set but PyNaCl is missing. "
                "Install hookyard[discord] or PINGs will not verify.",
                file=sys.stderr,
            )
    print("built by  KodYazicam  https://github.com/KodYazicam/hookyard")
    # The UI authenticates with ?token=..., which uvicorn would print verbatim
    # in the access log. Redact it before the server starts.
    install_access_log_redaction()
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

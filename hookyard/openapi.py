"""Turn OpenAPI 3 operations into replay target suggestions.

JSON documents work out of the box; YAML needs the optional PyYAML extra
(``hookyard[yaml]``)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote, urlsplit, urlunsplit

HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
MAX_SCHEMA_DEPTH = 8
# An example is serialized into the OpenAPI panel and the replay body, so its
# expanded JSON size is capped: a shared-schema DAG otherwise multiplies out
# to hundreds of megabytes even when each schema is expanded once.
MAX_EXAMPLE_VALUES = 10_000
_PATH_PARAM_RE = re.compile(r"\{([^{}]+)\}")
_FORMAT_EXAMPLES = {
    "date": "2024-01-01",
    "date-time": "2024-01-01T00:00:00Z",
    "email": "user@example.com",
    "hostname": "example.com",
    "ipv4": "127.0.0.1",
    "uri": "https://example.com",
    "url": "https://example.com",
    "uuid": "00000000-0000-4000-8000-000000000000",
}
_TYPE_EXAMPLES: dict[str, Any] = {
    "string": "string",
    "integer": 0,
    "number": 0,
    "boolean": False,
}


@dataclass(frozen=True)
class Operation:
    method: str
    path: str
    operation_id: str
    summary: str
    target: str | None
    body: str | None
    content_type: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "path": self.path,
            "operation_id": self.operation_id,
            "summary": self.summary,
            "target": self.target,
            "body": self.body,
            "content_type": self.content_type,
        }


def load_spec(path: str | Path) -> dict[str, Any]:
    """Read and validate an OpenAPI 3.0/3.1 JSON or YAML document."""
    file = Path(path)
    try:
        text = file.read_text(encoding="utf-8")
    except OSError as error:
        raise ValueError(f"cannot read OpenAPI file {file}: {error.strerror or error}") from error
    doc = _parse_document(text, file)
    if not isinstance(doc, dict):
        raise ValueError(f"{file} is not an OpenAPI document")
    version = doc.get("openapi")
    if not isinstance(version, str):
        raise ValueError(f"{file} is not an OpenAPI 3 document (missing 'openapi')")
    if not re.fullmatch(r"3\.(0|1)(\.\d+)?", version):
        raise ValueError(f"unsupported OpenAPI version {version}; only 3.0 and 3.1 are supported")
    return doc


def _parse_document(text: str, file: Path) -> Any:
    if file.suffix.lower() in {".yaml", ".yml"}:
        return _parse_yaml(text, file)
    try:
        return json.loads(text)
    except json.JSONDecodeError as error:
        raise ValueError(f"{file} is not valid JSON: {error.msg} (line {error.lineno})") from error
    except RecursionError:
        raise ValueError(f"{file} is nested too deeply to parse") from None
    except ValueError as error:
        # json.loads raises a plain ValueError for an integer past the
        # int-digit limit, which is not a JSONDecodeError.
        raise ValueError(f"{file} is not valid JSON: {error}") from error


def _parse_yaml(text: str, file: Path) -> Any:
    try:
        import yaml  # type: ignore
    except ImportError:
        raise ValueError(
            f'{file} is YAML; install PyYAML to read it: pip install "hookyard[yaml]"'
        ) from None
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as error:
        raise ValueError(f"{file} is not valid YAML: {error}") from error
    except RecursionError:
        raise ValueError(f"{file} is nested too deeply to parse") from None
    except (AttributeError, OverflowError, ValueError) as error:
        # PyYAML's timestamp constructor raises these instead of YAMLError for
        # a date it cannot build: AttributeError when the value does not match
        # its pattern, ValueError for year 0, OverflowError for a huge year.
        raise ValueError(f"{file} is not valid YAML: {error}") from error


def operations(doc: dict[str, Any], base_url: str | None = None) -> list[Operation]:
    """Extract operations with a replay target and an example JSON body."""
    paths = doc.get("paths")
    if not isinstance(paths, dict):
        return []
    found: list[Operation] = []
    for path, raw_item in paths.items():
        if not isinstance(path, str):
            continue
        item = _resolve_path_item(doc, raw_item)
        if not isinstance(item, dict):
            continue
        for method in HTTP_METHODS:
            operation = item.get(method)
            if not isinstance(operation, dict):
                continue
            body, content_type = _example_body(operation, doc)
            found.append(
                Operation(
                    method=method.upper(),
                    path=path,
                    operation_id=str(operation.get("operationId") or ""),
                    summary=str(operation.get("summary") or ""),
                    target=_target(doc, item, operation, path, base_url),
                    body=body,
                    content_type=content_type,
                )
            )
    return found


def match_operation(found: list[Operation], method: str, path: str) -> Operation | None:
    """Find the most specific operation matching a captured method and path.

    OpenAPI matches concrete paths before their templated counterparts, so
    ``/pets/mine`` must win over ``/pets/{id}`` even when the template is
    declared first. Between templates, the one with fewer parameters (and
    more literal text) is the better match. Ties keep document order.
    """
    wanted = method.upper()
    actual = path.split("?", 1)[0]
    best: Operation | None = None
    best_key: tuple[int, int] | None = None
    for operation in found:
        if operation.method != wanted:
            continue
        if not _path_matches(operation.path, actual):
            continue
        key = _specificity(operation.path)
        if best_key is None or key < best_key:
            best = operation
            best_key = key
    return best


def _specificity(template: str) -> tuple[int, int]:
    """Sort key for a matching path: fewer parameters, then more literals."""
    parameters = len(_PATH_PARAM_RE.findall(template))
    literals = len(_PATH_PARAM_RE.sub("", template))
    return parameters, -literals


def _target(
    doc: dict[str, Any],
    item: dict[str, Any],
    operation: dict[str, Any],
    path: str,
    base_url: str | None,
) -> str | None:
    filled = _fill_path(path, _path_values(doc, item, operation))
    if base_url:
        return _join(base_url, filled)
    server = _server_url(doc, item, operation)
    if not server:
        return None
    return _join(server, filled)


def _join(base: str, path: str) -> str | None:
    try:
        parts = urlsplit(base)
        # urlsplit() accepts a non-numeric or out-of-range port; only .port
        # raises, and a target with such a port can never be replayed.
        _ = parts.port
    except ValueError:
        # A malformed server URL (for example an unbalanced IPv6 bracket)
        # cannot address anything; behave like a non-http server.
        return None
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        return None
    base_path = parts.path.rstrip("/")
    joined = f"{base_path}/{path.lstrip('/')}"
    return urlunsplit((parts.scheme, parts.netloc, joined, "", ""))


def _server_url(doc: dict[str, Any], item: dict[str, Any], operation: dict[str, Any]) -> str | None:
    for source in (
        operation.get("servers"),
        item.get("servers"),
        doc.get("servers"),
    ):
        if not isinstance(source, list) or not source:
            continue
        for server in source:
            if not isinstance(server, dict):
                continue
            url = server.get("url")
            if not isinstance(url, str) or not url:
                continue
            variables = server.get("variables")
            if isinstance(variables, dict):
                url = _PATH_PARAM_RE.sub(
                    lambda match, variables=variables: _server_variable(variables, match.group(1)),
                    url,
                )
            try:
                parts = urlsplit(url)
                # Accessing .port rejects a non-numeric or out-of-range
                # port that urlsplit() alone would accept.
                _ = parts.port
            except ValueError:
                # Malformed server URLs are skipped like non-http ones.
                continue
            if parts.scheme in {"http", "https"} and parts.netloc:
                return url
        return None
    return None


def _server_variable(variables: dict[str, Any], name: str) -> str:
    variable = variables.get(name)
    if isinstance(variable, dict) and variable.get("default") is not None:
        return str(variable["default"])
    return "{" + name + "}"


def _path_values(
    doc: dict[str, Any], item: dict[str, Any], operation: dict[str, Any]
) -> dict[str, Any]:
    values: dict[str, Any] = {}
    for source in (item.get("parameters"), operation.get("parameters")):
        if not isinstance(source, list):
            continue
        for parameter in source:
            parameter = _resolve(doc, parameter)
            if not isinstance(parameter, dict) or parameter.get("in") != "path":
                continue
            name = parameter.get("name")
            if not isinstance(name, str) or not name:
                continue
            value = _parameter_example(doc, parameter)
            if value is not None:
                values[name] = value
    return values


def _parameter_example(doc: dict[str, Any], parameter: dict[str, Any]) -> Any:
    if "example" in parameter and parameter["example"] is not None:
        return parameter["example"]
    # The schema is often a $ref into components; read through it like the
    # rest of the document instead of silently leaving {param} in the target.
    schema = _resolve(doc, parameter.get("schema"))
    if not isinstance(schema, dict):
        return None
    if schema.get("example") is not None:
        return schema["example"]
    if schema.get("default") is not None:
        return schema["default"]
    enum = schema.get("enum")
    if isinstance(enum, list) and enum:
        return enum[0]
    return _TYPE_EXAMPLES.get(str(schema.get("type")))


def _fill_path(path: str, values: dict[str, Any]) -> str:
    def replace(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in values:
            return match.group(0)
        # A spec may carry a lone surrogate in an example; replace it instead
        # of letting an unencodable value kill startup.
        return quote(str(values[name]), safe="", errors="replace")

    return _PATH_PARAM_RE.sub(replace, path)


def _path_matches(template: str, actual: str) -> bool:
    expected_segments = [seg for seg in template.strip("/").split("/") if seg]
    actual_segments = [seg for seg in actual.strip("/").split("/") if seg]
    if len(expected_segments) != len(actual_segments):
        return False
    return all(
        _segment_matches(expected, got)
        for expected, got in zip(expected_segments, actual_segments, strict=True)
    )


def _segment_matches(template: str, actual: str) -> bool:
    """Match one path segment of a template against a captured one.

    A template segment is literals separated by ``{param}`` wildcards, each
    matching at least one character. This is matched by walking the literals
    instead of building ``[^/]+`` regexes: several adjacent wildcards used to
    backtrack exponentially on a long segment. The earliest occurrence of a
    literal leaves the most room for the rest, and the wildcard that follows
    it can absorb the difference, so a single left-to-right pass decides it.
    """
    if "/" in actual:
        # A wildcard never crosses a segment boundary.
        return False
    literals = _PATH_PARAM_RE.split(template)[0::2]
    if len(literals) == 1:
        return template == actual
    if not actual.startswith(literals[0]):
        return False
    pos = len(literals[0])
    for literal in literals[1:-1]:
        found = actual.find(literal, pos + 1)
        if found < 0:
            return False
        pos = found + len(literal)
    last = literals[-1]
    # The last literal ends the segment, and the wildcard before it takes at
    # least one character.
    return actual.endswith(last) and len(actual) - len(last) > pos


def _example_body(operation: dict[str, Any], doc: dict[str, Any]) -> tuple[str | None, str]:
    request_body = _resolve(doc, operation.get("requestBody"))
    if not isinstance(request_body, dict):
        return None, "application/json"
    content = request_body.get("content")
    if not isinstance(content, dict) or not content:
        return None, "application/json"
    content_type = "application/json" if "application/json" in content else next(iter(content))
    media = _resolve(doc, content.get(content_type))
    if not isinstance(media, dict):
        return None, content_type

    value: Any = None
    if "example" in media:
        value = media["example"]
    else:
        examples = media.get("examples")
        if isinstance(examples, dict):
            for entry in examples.values():
                entry = _resolve(doc, entry)
                if isinstance(entry, dict) and "value" in entry:
                    value = entry["value"]
                    break
    if value is None and "schema" in media:
        value = _example_from_schema(media["schema"], doc, cache={})
    if value is not None and _value_count(value, MAX_EXAMPLE_VALUES) > MAX_EXAMPLE_VALUES:
        # A shared YAML node expands once per reference when serialized; drop
        # an example past the same cap the schema path applies.
        value = None
    if value is None:
        return None, content_type
    try:
        return json.dumps(value, indent=2), content_type
    except (TypeError, ValueError, RecursionError):
        # An example nested past the serializer's limit is not worth a crash;
        # the operation is still listed without a body.
        return None, content_type


def _example_from_schema(
    schema: Any,
    doc: dict[str, Any],
    depth: int = 0,
    seen: set[str] | None = None,
    cache: dict[int, tuple[Any, int]] | None = None,
) -> Any:
    value, _size = _example_with_size(schema, doc, depth, seen, cache)
    return value


def _value_count(value: Any, limit: int) -> int:
    """Count the JSON values ``value`` serializes to, at most ``limit + 1``.

    YAML anchors make a parsed document a DAG, and json.dumps expands a shared
    node once per reference: a 474-byte spec became an 11 MB body. A memo per
    distinct container keeps the count linear in the document, and a cycle
    (which YAML can build) counts as over the limit instead of looping.
    """
    counts: dict[int, int] = {}
    active: set[int] = set()

    def count(node: Any) -> int:
        if not isinstance(node, (dict, list, tuple)):
            return 1
        key = id(node)
        if key in counts:
            return counts[key]
        if key in active:
            return limit + 1
        active.add(key)
        total = 1
        for child in node.values() if isinstance(node, dict) else node:
            total += count(child)
            if total > limit:
                break
        active.discard(key)
        counts[key] = limit + 1 if total > limit else total
        return counts[key]

    try:
        return count(value)
    except RecursionError:
        return limit + 1


def _example_with_size(
    schema: Any,
    doc: dict[str, Any],
    depth: int,
    seen: set[str] | None,
    cache: dict[int, tuple[Any, int]] | None,
) -> tuple[Any, int]:
    """Build an example and its expanded size (one per JSON value).

    A shared schema is expanded once: without the cache a DAG of ``$ref``s
    costs ``fanout^depth`` calls (a 3 KB spec took 29 s). The size is what
    gets serialized, and caching alone still built a 220 MB body from that
    spec, so an example larger than ``MAX_EXAMPLE_VALUES`` is dropped.
    """
    if depth > MAX_SCHEMA_DEPTH:
        return None, 1
    if seen is None:
        seen = set()
    schema = _resolve(doc, schema, seen)
    if not isinstance(schema, dict):
        return None, 1
    if cache is None:
        cache = {}
    if id(schema) in cache:
        return cache[id(schema)]
    value, size = _example_resolved(schema, doc, depth, seen, cache)
    if size > MAX_EXAMPLE_VALUES:
        value, size = None, 1
    cache[id(schema)] = (value, size)
    return value, size


def _example_resolved(
    schema: dict[str, Any],
    doc: dict[str, Any],
    depth: int,
    seen: set[str],
    cache: dict[int, tuple[Any, int]],
) -> tuple[Any, int]:
    for key in ("example", "default", "const"):
        if key in schema and schema[key] is not None:
            return schema[key], _value_count(schema[key], MAX_EXAMPLE_VALUES)
    enum = schema.get("enum")
    if isinstance(enum, list) and enum:
        return enum[0], _value_count(enum[0], MAX_EXAMPLE_VALUES)

    all_of = schema.get("allOf")
    if isinstance(all_of, list) and all_of:
        merged: dict[str, Any] = {}
        total = 1
        for part in all_of:
            value, size = _example_with_size(part, doc, depth + 1, set(seen), cache)
            total += size
            if isinstance(value, dict):
                merged.update(value)
        return (merged or None), total
    one_of = schema.get("oneOf") or schema.get("anyOf")
    if isinstance(one_of, list) and one_of:
        return _example_with_size(one_of[0], doc, depth + 1, set(seen), cache)

    kind = schema.get("type")
    if isinstance(kind, list):
        # JSON Schema 2020-12 (OpenAPI 3.1) allows a union such as
        # ["string", "null"]; use the first member that is not "null".
        kind = next((entry for entry in kind if entry != "null"), None)
    if kind is not None and not isinstance(kind, str):
        # A malformed type cannot be looked up as a hashable name.
        return None, 1
    if kind == "object" or "properties" in schema:
        properties = schema.get("properties")
        if not isinstance(properties, dict):
            return {}, 1
        example: dict[str, Any] = {}
        total = 1
        for name, prop in properties.items():
            value, size = _example_with_size(prop, doc, depth + 1, set(seen), cache)
            example[name] = value
            total += size
        return example, total
    if kind == "array":
        item, size = _example_with_size(schema.get("items"), doc, depth + 1, set(seen), cache)
        return ([item] if item is not None else []), 1 + size
    if kind == "string":
        return _FORMAT_EXAMPLES.get(str(schema.get("format")), "string"), 1
    if kind in _TYPE_EXAMPLES:
        return _TYPE_EXAMPLES[kind], 1
    return None, 1


def _resolve(doc: dict[str, Any], node: Any, seen: set[str] | None = None) -> Any:
    """Resolve a chain of local ``#`` references; external ones return None.

    A reference may point at another reference (JSON Schema allows it and
    generated specs use it), so follow the chain until the value is no longer
    a Reference Object. ``seen`` detects a cycle and is shared with the
    caller, so a recursive schema still stops.
    """
    visited = seen if seen is not None else set()
    while isinstance(node, dict):
        ref = node.get("$ref")
        if not isinstance(ref, str):
            return node
        if ref != "#" and not ref.startswith("#/"):
            return None
        if ref in visited:
            return None
        visited.add(ref)
        target: Any = doc
        if ref != "#":
            for part in ref[2:].split("/"):
                # The fragment is a URI: percent-decode it first, then undo
                # the JSON Pointer escapes (~1 is '/', ~0 is '~').
                part = unquote(part).replace("~1", "/").replace("~0", "~")
                if isinstance(target, list):
                    # RFC 6901: an array index is a digit sequence without a
                    # leading zero (and no sign).
                    if (
                        not part.isascii()
                        or not part.isdigit()
                        or (len(part) > 1 and part.startswith("0"))
                    ):
                        return None
                    try:
                        index = int(part)
                    except ValueError:
                        # CPython refuses to convert more than 4300 digits,
                        # and an index that long addresses nothing anyway.
                        return None
                    if index >= len(target):
                        return None
                    target = target[index]
                elif isinstance(target, dict):
                    if part not in target:
                        return None
                    target = target[part]
                else:
                    return None
        node = target
    return node


def _resolve_path_item(doc: dict[str, Any], item: Any) -> Any:
    """Resolve a Path Item Object ``$ref`` and keep its sibling fields.

    A path item may reference another one (OpenAPI 3.0 allows any local
    object; 3.1 adds ``components.pathItems``). Siblings next to ``$ref`` are
    merged over the referenced fields: the spec leaves that overlap
    undefined, and local fields winning is what common tooling does. A
    broken or external reference contributes only the siblings, exactly
    like the inline object would without them.
    """
    if not isinstance(item, dict) or not isinstance(item.get("$ref"), str):
        return item
    resolved = _resolve(doc, item)
    siblings = {key: value for key, value in item.items() if key != "$ref"}
    if not isinstance(resolved, dict):
        return siblings
    return {**resolved, **siblings}

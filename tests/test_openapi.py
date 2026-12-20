from __future__ import annotations

import json
import sys
import time

import pytest
from fastapi.testclient import TestClient

from hookyard.app import create_app
from hookyard.cli import build_parser
from hookyard.openapi import (
    _example_from_schema,
    _resolve,
    _segment_matches,
    load_spec,
    match_operation,
    operations,
)


def spec() -> dict:
    return {
        "openapi": "3.1.0",
        "info": {"title": "Shop", "version": "1.0.0"},
        "servers": [{"url": "https://api.example.com/v1"}],
        "paths": {
            "/webhooks/stripe": {
                "post": {
                    "operationId": "stripeWebhook",
                    "summary": "Stripe events",
                    "requestBody": {
                        "content": {
                            "application/json": {"schema": {"$ref": "#/components/schemas/Event"}}
                        }
                    },
                }
            },
            "/webhooks/{provider}/events": {
                "post": {
                    "operationId": "providerWebhook",
                    "parameters": [
                        {
                            "name": "provider",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "string", "enum": ["github", "stripe"]},
                        }
                    ],
                    "requestBody": {
                        "content": {"application/json": {"example": {"hello": "world"}}}
                    },
                }
            },
            "/files/{name}": {
                "post": {
                    "operationId": "uploadFile",
                    "parameters": [
                        {
                            "name": "name",
                            "in": "path",
                            "example": "a b/c",
                            "schema": {"type": "string"},
                        }
                    ],
                }
            },
            "/health": {"get": {"operationId": "health"}},
        },
        "components": {
            "schemas": {
                "Event": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string", "format": "uuid"},
                        "amount": {"type": "integer"},
                        "paid": {"type": "boolean"},
                        "tags": {"type": "array", "items": {"type": "string"}},
                        "customer": {"$ref": "#/components/schemas/Customer"},
                    },
                },
                "Customer": {
                    "type": "object",
                    "properties": {"email": {"type": "string", "format": "email"}},
                },
            }
        },
    }


def test_load_spec_accepts_30_and_31(tmp_path) -> None:
    path = tmp_path / "spec.json"
    path.write_text(json.dumps(spec()), encoding="utf-8")
    assert load_spec(path)["openapi"] == "3.1.0"

    doc = spec()
    doc["openapi"] = "3.0.3"
    path.write_text(json.dumps(doc), encoding="utf-8")
    assert load_spec(path)["openapi"] == "3.0.3"


@pytest.mark.parametrize("version", ["3.10.0", "3.1abc", "3.01.0", "4.0.0"])
def test_load_spec_rejects_versions_that_only_share_a_prefix(tmp_path, version: str) -> None:
    path = tmp_path / "spec.json"
    path.write_text(json.dumps({"openapi": version, "paths": {}}), encoding="utf-8")
    with pytest.raises(ValueError, match="unsupported OpenAPI version"):
        load_spec(path)


@pytest.mark.parametrize(
    "payload, message",
    [
        ("not json", "not valid JSON"),
        (json.dumps({"paths": {}}), "missing 'openapi'"),
        (json.dumps({"openapi": "2.0"}), "unsupported OpenAPI version"),
        (json.dumps([]), "not an OpenAPI document"),
    ],
)
def test_load_spec_rejects_bad_documents(tmp_path, payload: str, message: str) -> None:
    path = tmp_path / "spec.json"
    path.write_text(payload, encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        load_spec(path)


def test_load_spec_reports_json_the_parser_cannot_analyze(tmp_path) -> None:
    path = tmp_path / "spec.json"
    path.write_text("[" * 10_000 + "]" * 10_000, encoding="utf-8")
    # 3.14 parses the document and rejects its shape; older versions raise
    # RecursionError from the parser. Both surface as a ValueError.
    with pytest.raises(ValueError):
        load_spec(path)

    path.write_text('{"openapi": "3.0.0", "x": ' + "1" * 5000 + "}", encoding="utf-8")
    with pytest.raises(ValueError, match="not valid JSON"):
        load_spec(path)


def test_operations_skip_an_example_that_cannot_be_serialized(monkeypatch) -> None:
    # CPython 3.14's JSON encoder handles any depth, so force the failure the
    # guard exists for instead of depending on the interpreter's limit.
    def boom(*args, **kwargs):
        raise RecursionError

    monkeypatch.setattr("hookyard.openapi.json.dumps", boom)
    doc = {
        "openapi": "3.0.0",
        "paths": {
            "/x": {
                "post": {"requestBody": {"content": {"application/json": {"example": {"a": 1}}}}}
            }
        },
    }
    found = operations(doc)
    assert len(found) == 1
    assert found[0].body is None


def test_load_spec_missing_file(tmp_path) -> None:
    with pytest.raises(ValueError, match="cannot read OpenAPI file"):
        load_spec(tmp_path / "missing.json")


def test_load_spec_reads_yaml(tmp_path) -> None:
    path = tmp_path / "spec.yaml"
    path.write_text(
        """
openapi: "3.1.0"
info:
  title: Shop
  version: "1.0.0"
paths:
  /health:
    get:
      operationId: health
""",
        encoding="utf-8",
    )
    doc = load_spec(path)
    assert doc["openapi"] == "3.1.0"
    assert [operation.operation_id for operation in operations(doc)] == ["health"]


def test_load_spec_reports_invalid_yaml(tmp_path) -> None:
    path = tmp_path / "spec.yml"
    path.write_text("openapi: [unclosed", encoding="utf-8")
    with pytest.raises(ValueError, match="not valid YAML"):
        load_spec(path)


@pytest.mark.parametrize("stamp", ["999999999999999999999-01-01", "0000-01-01"])
def test_load_spec_reports_a_timestamp_yaml_cannot_build(tmp_path, stamp) -> None:
    # PyYAML's timestamp constructor raises AttributeError or ValueError, not
    # YAMLError, for a date it cannot represent: it must not reach the CLI as
    # a traceback.
    path = tmp_path / "spec.yaml"
    path.write_text(f"openapi: '3.1.0'\nstamp: !!timestamp {stamp}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="not valid YAML"):
        load_spec(path)


def test_load_spec_explains_missing_yaml_support(tmp_path, monkeypatch) -> None:
    path = tmp_path / "spec.yaml"
    path.write_text("openapi: '3.1.0'", encoding="utf-8")
    monkeypatch.setitem(sys.modules, "yaml", None)
    with pytest.raises(ValueError, match="hookyard\\[yaml\\]"):
        load_spec(path)


def test_operations_extract_targets_and_example_bodies() -> None:
    found = operations(spec())
    by_id = {operation.operation_id: operation for operation in found}
    assert set(by_id) == {
        "stripeWebhook",
        "providerWebhook",
        "uploadFile",
        "health",
    }

    stripe = by_id["stripeWebhook"]
    assert stripe.method == "POST"
    assert stripe.target == "https://api.example.com/v1/webhooks/stripe"
    assert stripe.body is not None
    body = json.loads(stripe.body)
    assert body["id"] == "00000000-0000-4000-8000-000000000000"
    assert body["amount"] == 0
    assert body["paid"] is False
    assert body["tags"] == ["string"]
    assert body["customer"]["email"] == "user@example.com"

    assert by_id["providerWebhook"].target == ("https://api.example.com/v1/webhooks/github/events")
    assert json.loads(by_id["providerWebhook"].body or "{}") == {"hello": "world"}
    assert by_id["uploadFile"].target == "https://api.example.com/v1/files/a%20b%2Fc"
    assert by_id["health"].target == "https://api.example.com/v1/health"


def test_operations_resolve_a_path_item_reference() -> None:
    doc = {
        "openapi": "3.1.0",
        "servers": [{"url": "http://127.0.0.1:3000"}],
        "paths": {
            "/hooks/x": {"$ref": "#/components/pathItems/x"},
            # Siblings next to $ref are kept; local fields win over the target.
            "/hooks/y": {"$ref": "#/components/pathItems/x", "get": {"operationId": "localGet"}},
            # An external reference is not resolved, but never crashes.
            "/hooks/z": {"$ref": "https://example.com/path-item.json"},
            # A broken local reference keeps only the inline siblings.
            "/hooks/broken": {"$ref": "#/components/pathItems/missing", "put": {}},
        },
        "components": {
            "pathItems": {
                "x": {
                    "post": {
                        "operationId": "xPost",
                        "requestBody": {
                            "content": {"application/json": {"example": {"from": "ref"}}}
                        },
                    }
                }
            }
        },
    }

    found = operations(doc)

    by_route = {(operation.method, operation.path): operation for operation in found}
    assert set(by_route) == {
        ("POST", "/hooks/x"),
        ("POST", "/hooks/y"),
        ("GET", "/hooks/y"),
        ("PUT", "/hooks/broken"),
    }
    assert by_route[("POST", "/hooks/x")].target == "http://127.0.0.1:3000/hooks/x"
    assert json.loads(by_route[("POST", "/hooks/x")].body or "{}") == {"from": "ref"}
    assert by_route[("GET", "/hooks/y")].operation_id == "localGet"
    assert match_operation(found, "post", "/hooks/x") is not None


def test_operations_respect_server_precedence_and_base_url() -> None:
    doc = spec()
    doc["paths"]["/health"]["get"]["servers"] = [{"url": "http://127.0.0.1:9000"}]
    doc["paths"]["/webhooks/stripe"]["servers"] = [{"url": "/relative"}]
    found = {operation.operation_id: operation for operation in operations(doc)}
    assert found["health"].target == "http://127.0.0.1:9000/health"
    assert found["stripeWebhook"].target is None

    overridden = {
        operation.operation_id: operation
        for operation in operations(doc, "http://localhost:3000/api")
    }
    assert overridden["stripeWebhook"].target == ("http://localhost:3000/api/webhooks/stripe")


def test_operations_expand_server_variables() -> None:
    doc = spec()
    doc["servers"] = [
        {
            "url": "https://{region}.example.com",
            "variables": {"region": {"default": "eu"}},
        }
    ]
    found = {operation.operation_id: operation for operation in operations(doc)}
    assert found["health"].target == "https://eu.example.com/health"


def test_schema_examples_handle_all_of_one_of_and_cycles() -> None:
    doc = spec()
    doc["components"]["schemas"]["Combined"] = {
        "allOf": [
            {"type": "object", "properties": {"a": {"type": "string"}}},
            {"type": "object", "properties": {"b": {"type": "integer"}}},
        ]
    }
    doc["components"]["schemas"]["Choice"] = {"oneOf": [{"type": "boolean"}]}
    doc["components"]["schemas"]["Cycle"] = {"$ref": "#/components/schemas/Cycle"}

    assert _example_from_schema({"$ref": "#/components/schemas/Combined"}, doc) == {
        "a": "string",
        "b": 0,
    }
    assert _example_from_schema({"$ref": "#/components/schemas/Choice"}, doc) is False
    assert _example_from_schema({"$ref": "#/components/schemas/Cycle"}, doc) is None


def test_schema_examples_accept_a_31_type_union() -> None:
    doc = spec()
    assert _example_from_schema({"type": ["string", "null"]}, doc) == "string"
    assert _example_from_schema({"type": ["null", "integer"]}, doc) == 0
    assert _example_from_schema({"type": {"not": "a string"}}, doc) is None


def test_path_parameter_example_with_a_surrogate_still_builds_a_target() -> None:
    doc = {
        "openapi": "3.0.0",
        "paths": {
            "/x/{id}": {
                "get": {
                    "parameters": [{"in": "path", "name": "id", "schema": {"example": "\ud800"}}],
                    "servers": [{"url": "http://127.0.0.1:9"}],
                }
            }
        },
    }
    found = operations(doc)
    assert len(found) == 1
    assert found[0].target == "http://127.0.0.1:9/x/%3F"


def test_path_parameter_schema_ref_is_resolved() -> None:
    doc = {
        "openapi": "3.0.0",
        "servers": [{"url": "http://127.0.0.1:3000"}],
        "paths": {
            "/pets/{id}": {
                "get": {
                    "parameters": [
                        {
                            "name": "id",
                            "in": "path",
                            "required": True,
                            "schema": {"$ref": "#/components/schemas/Id"},
                        }
                    ]
                }
            }
        },
        "components": {"schemas": {"Id": {"type": "integer", "example": 7}}},
    }
    assert operations(doc)[0].target == "http://127.0.0.1:3000/pets/7"


def test_schema_examples_reuse_a_ref_for_sibling_properties() -> None:
    doc = spec()
    doc["components"]["schemas"]["Address"] = {
        "type": "object",
        "properties": {"city": {"type": "string"}},
    }
    schema = {
        "type": "object",
        "properties": {
            "home": {"$ref": "#/components/schemas/Address"},
            "work": {"$ref": "#/components/schemas/Address"},
            "tags": {
                "type": "array",
                "items": {"$ref": "#/components/schemas/Address"},
            },
        },
    }

    assert _example_from_schema(schema, doc) == {
        "home": {"city": "string"},
        "work": {"city": "string"},
        "tags": [{"city": "string"}],
    }


def test_shared_schema_dag_builds_each_example_once() -> None:
    # Every level references the one below seven times: without memoizing,
    # the example expanded 7^8 times and operations() took ~29 s.
    schemas: dict = {"S0": {"type": "string"}}
    for level in range(1, 9):
        schemas[f"S{level}"] = {
            "type": "object",
            "properties": {
                f"p{index}": {"$ref": f"#/components/schemas/S{level - 1}"} for index in range(7)
            },
        }
    doc = {
        "openapi": "3.0.0",
        "components": {"schemas": schemas},
        "paths": {
            "/x": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {"schema": {"$ref": "#/components/schemas/S8"}}
                        }
                    }
                }
            }
        },
    }
    started = time.monotonic()
    found = operations(doc)
    assert time.monotonic() - started < 2.0
    assert len(found) == 1


def _shared_example(depth: int) -> list:
    """A DAG like a YAML anchor: 2**depth values behind ``depth`` lists."""
    value: list = [0]
    for _ in range(depth):
        value = [value, value]
    return value


def test_a_shared_media_example_is_dropped_past_the_size_cap() -> None:
    # json.dumps expands a shared node once per reference: without a size
    # check a 474-byte YAML spec became a 10.8 MB body. 2**15 is past the cap.
    doc = spec()
    doc["paths"]["/webhooks/stripe"]["post"]["requestBody"] = {
        "content": {"application/json": {"example": _shared_example(15)}}
    }
    assert operations(doc)[0].body is None


def test_a_shared_schema_example_is_bounded() -> None:
    doc = spec()
    doc["paths"]["/webhooks/stripe"]["post"]["requestBody"] = {
        "content": {
            "application/json": {
                "schema": {
                    "type": "object",
                    "properties": {"v": {"example": _shared_example(15)}},
                }
            }
        }
    }
    body = operations(doc)[0].body or ""
    assert len(body) < 1000


def test_a_shared_example_within_the_cap_is_kept() -> None:
    doc = spec()
    doc["paths"]["/webhooks/stripe"]["post"]["requestBody"] = {
        "content": {"application/json": {"example": _shared_example(5)}}
    }
    body = operations(doc)[0].body
    assert body is not None
    assert body.count("0") == 32


def test_match_operation_literal_templated_and_method() -> None:
    found = operations(spec())
    assert match_operation(found, "post", "/webhooks/stripe").operation_id == ("stripeWebhook")
    assert match_operation(found, "POST", "/webhooks/stripe/").operation_id == ("stripeWebhook")
    assert match_operation(found, "post", "/webhooks/github/events").operation_id == (
        "providerWebhook"
    )
    assert match_operation(found, "POST", "/webhooks/github/events?attempt=2").operation_id == (
        "providerWebhook"
    )
    assert match_operation(found, "get", "/webhooks/stripe") is None
    assert match_operation(found, "post", "/webhooks/stripe/extra") is None
    assert match_operation(found, "post", "/nope") is None


def test_match_operation_prefers_a_concrete_path_over_a_templated_one() -> None:
    # OpenAPI matches concrete paths before templated ones, whatever the
    # document order: the capture /pets/mine is not /pets/{id}.
    doc = {
        "openapi": "3.1.0",
        "paths": {
            "/pets/{id}": {"get": {"operationId": "getPet"}},
            "/pets/mine": {"get": {"operationId": "getMyPets"}},
        },
    }
    found = operations(doc)
    assert match_operation(found, "get", "/pets/mine").operation_id == "getMyPets"
    assert match_operation(found, "get", "/pets/42").operation_id == "getPet"


def test_match_operation_prefers_the_less_templated_operation() -> None:
    doc = {
        "openapi": "3.1.0",
        "paths": {
            "/{owner}/{repo}": {"get": {"operationId": "generic"}},
            "/{owner}/stats": {"get": {"operationId": "ownerStats"}},
        },
    }
    found = operations(doc)
    # Both templates match /octo/stats; the literal segment is more specific.
    assert match_operation(found, "get", "/octo/stats").operation_id == "ownerStats"
    assert match_operation(found, "get", "/octo/hello").operation_id == "generic"


def test_match_operation_keeps_document_order_on_a_tie() -> None:
    doc = {
        "openapi": "3.1.0",
        "paths": {
            "/{a}/x": {"get": {"operationId": "first"}},
            "/y/{b}": {"get": {"operationId": "second"}},
        },
    }
    found = operations(doc)
    # Equal parameter count and literal length: the first declaration wins.
    assert match_operation(found, "get", "/y/x").operation_id == "first"


def test_segment_matching_handles_several_wildcards_in_one_segment() -> None:
    assert _segment_matches("{a}{b}{c}Z", "abcdefZ")
    assert _segment_matches("{a}-{b}-{c}Z", "a-b-cZ")
    assert _segment_matches("x{a}y{b}z", "xaybz")
    # A wildcard takes at least one character, so the literal needs room.
    assert not _segment_matches("{a}ab{b}", "ab")
    assert not _segment_matches("{a}{b}{c}Z", "abcdef")
    # A wildcard never crosses a segment boundary.
    assert not _segment_matches("{a}", "a/b")


def test_segment_matching_is_linear_on_a_long_segment() -> None:
    # Several adjacent wildcards used to backtrack exponentially: 1601
    # characters took over a second, so an 8 KB capture path blocked the
    # event loop for minutes. The no-match case explores every split.
    started = time.perf_counter()
    assert not _segment_matches("{a}{b}{c}Z", "x-" * 4000)
    assert time.perf_counter() - started < 2.0


def test_operations_follow_chained_local_refs() -> None:
    doc = {
        "openapi": "3.1.0",
        "servers": [{"url": "http://127.0.0.1:3000"}],
        "paths": {
            "/pets/{id}": {
                "post": {
                    "operationId": "updatePet",
                    "parameters": [{"$ref": "#/components/parameters/A"}],
                    "requestBody": {"$ref": "#/components/requestBodies/UpdatePet"},
                }
            }
        },
        "components": {
            "parameters": {
                "A": {"$ref": "#/components/parameters/B"},
                "B": {
                    "name": "id",
                    "in": "path",
                    "schema": {"type": "integer", "example": 7},
                },
            },
            "requestBodies": {
                "UpdatePet": {"$ref": "#/components/requestBodies/RealBody"},
                "RealBody": {
                    "content": {"application/json": {"schema": {"$ref": "#/components/schemas/A"}}}
                },
            },
            "schemas": {
                "A": {"$ref": "#/components/schemas/B"},
                "B": {"type": "object", "properties": {"name": {"type": "string"}}},
            },
        },
    }
    operation = operations(doc)[0]
    assert operation.target == "http://127.0.0.1:3000/pets/7"
    assert json.loads(operation.body or "{}") == {"name": "string"}


def test_chained_refs_stop_on_a_cycle() -> None:
    doc = {"a": {"$ref": "#/b"}, "b": {"$ref": "#/a"}}
    assert _resolve(doc, {"$ref": "#/a"}) is None
    # A chain that ends in a plain value is returned as is.
    assert _resolve({"a": {"$ref": "#/b"}, "b": 5}, {"$ref": "#/a"}) == 5


def test_resolve_follows_every_valid_pointer_form() -> None:
    doc = {
        "components": {"schemas": {"Foo": {"oneOf": [{"type": "string"}]}}},
        "Foo Bar": 42,
        "slash/name": 1,
        "tilde~name": 2,
    }
    # Array indices, percent-encoded tokens, and the document root are valid
    # JSON Pointers (RFC 6901 in its URI fragment form).
    assert _resolve(doc, {"$ref": "#/components/schemas/Foo/oneOf/0"}) == {"type": "string"}
    assert _resolve(doc, {"$ref": "#/Foo%20Bar"}) == 42
    assert _resolve(doc, {"$ref": "#/slash~1name"}) == 1
    assert _resolve(doc, {"$ref": "#/tilde~0name"}) == 2
    assert _resolve(doc, {"$ref": "#"}) is doc
    # Invalid pointers stay unresolved.
    for ref in (
        "#/components/schemas/Foo/oneOf/01",  # leading zero
        "#/components/schemas/Foo/oneOf/1",  # out of range
        "#/components/schemas/Foo/oneOf/-",  # "-" indexes nothing
        "#/components/schemas/Foo/oneOf/x",  # not a number
        "#/components/schemas/Foo/oneOf/" + "1" * 5000,  # too many digits for int()
        "#/missing",
        "other.json#/a",  # external
    ):
        assert _resolve(doc, {"$ref": ref}) is None, ref


def test_openapi_endpoint_matches_and_reports_misses() -> None:
    client = TestClient(create_app(openapi_spec=spec()))
    created = client.post("/b/hooks/webhooks/stripe", content=b'{"ok":true}').json()

    matched = client.get(f"/api/bins/hooks/{created['id']}/openapi").json()
    assert matched["matched"] is True
    assert matched["operation"]["operation_id"] == "stripeWebhook"
    assert matched["target"] == "https://api.example.com/v1/webhooks/stripe"

    other = client.post("/b/hooks/other", content=b"{}").json()
    miss = client.get(f"/api/bins/hooks/{other['id']}/openapi").json()
    assert miss == {"matched": False, "reason": "no matching operation"}

    assert client.get("/api/bins/hooks/nope/openapi").status_code == 404


def test_openapi_endpoint_without_spec() -> None:
    client = TestClient(create_app())
    created = client.post("/b/hooks/webhooks/stripe", content=b"{}").json()
    data = client.get(f"/api/bins/hooks/{created['id']}/openapi").json()
    assert data == {"matched": False, "reason": "no OpenAPI spec loaded"}


def test_cli_openapi_flags() -> None:
    args = build_parser().parse_args(
        ["--openapi", "spec.json", "--openapi-base-url", "http://127.0.0.1:3000"]
    )
    assert args.openapi == "spec.json"
    assert args.openapi_base_url == "http://127.0.0.1:3000"


def test_a_malformed_base_url_produces_no_target() -> None:
    found = operations({"openapi": "3.1.0", "paths": {"/hook": {"post": {}}}}, "http://[::1")
    assert len(found) == 1
    assert found[0].target is None


def test_a_malformed_server_url_is_skipped() -> None:
    document = {
        "openapi": "3.1.0",
        "servers": [{"url": "http://[::1"}, {"url": "http://127.0.0.1:3000"}],
        "paths": {"/hook": {"post": {}}},
    }
    found = operations(document)
    assert found[0].target == "http://127.0.0.1:3000/hook"


def test_a_server_url_with_an_invalid_port_is_skipped() -> None:
    document = {
        "openapi": "3.1.0",
        "servers": [
            {"url": "http://127.0.0.1:notaport"},
            {"url": "http://127.0.0.1:70000"},
            {"url": "http://127.0.0.1:3000"},
        ],
        "paths": {"/hook": {"post": {}}},
    }
    found = operations(document)
    assert found[0].target == "http://127.0.0.1:3000/hook"


def test_a_base_url_with_an_invalid_port_produces_no_target() -> None:
    document = {"openapi": "3.1.0", "paths": {"/hook": {"post": {}}}}
    for base_url in ("http://127.0.0.1:notaport", "http://127.0.0.1:70000"):
        found = operations(document, base_url)
        assert len(found) == 1
        assert found[0].target is None

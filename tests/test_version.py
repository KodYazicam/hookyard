from __future__ import annotations

import re
from pathlib import Path

from fastapi.testclient import TestClient

import hookyard
from hookyard.app import create_app


def test_version_matches_pyproject() -> None:
    """The CLI, MCP server, and package metadata must report one version.

    The release workflow checks the git tag against pyproject.toml and runs
    pytest before building, so this keeps a stale ``__version__`` from being
    published (as happened when 1.5.0 bumped only pyproject.toml).
    """
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    text = pyproject.read_text(encoding="utf-8")
    # Only the [project] table counts: a [tool.*] section could define its own
    # version line later, and a whole-file search would silently match that.
    project = text.split("[project]", 1)[1].split("\n[", 1)[0]
    match = re.search(r'^version = "([^"]+)"$', project, re.MULTILINE)
    assert match is not None, "pyproject.toml has no project version"
    assert hookyard.__version__ == match.group(1)


def test_openapi_document_reports_the_package_version() -> None:
    """The schema served at /openapi.json carries the real version."""
    document = TestClient(create_app()).get("/openapi.json").json()
    assert document["info"]["version"] == hookyard.__version__


def test_openapi_document_has_unique_operation_ids() -> None:
    """The catch routes would repeat one id per method; they stay out."""
    document = TestClient(create_app()).get("/openapi.json").json()
    ids = [
        operation["operationId"]
        for methods in document["paths"].values()
        for operation in methods.values()
        if isinstance(operation, dict) and "operationId" in operation
    ]
    assert ids
    assert len(ids) == len(set(ids))

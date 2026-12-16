from __future__ import annotations

import re
from pathlib import Path

import hookyard


def test_version_matches_pyproject() -> None:
    """The CLI, MCP server, and package metadata must report one version.

    The release workflow checks the git tag against pyproject.toml and runs
    pytest before building, so this keeps a stale ``__version__`` from being
    published (as happened when 1.5.0 bumped only pyproject.toml).
    """
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    match = re.search(
        r'^version = "([^"]+)"$',
        pyproject.read_text(encoding="utf-8"),
        re.MULTILINE,
    )
    assert match is not None, "pyproject.toml has no project version"
    assert hookyard.__version__ == match.group(1)

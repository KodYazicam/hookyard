"""Atomic, private file writes for data files and archives.

Captured webhooks and portable archives can contain live secrets, so files
are created owner-only (0600) regardless of the process umask. The write goes
through a unique temporary file in the target directory and an atomic replace,
so a crash or a full disk never leaves a half-written document.
"""

from __future__ import annotations

import contextlib
import os
import tempfile
from collections.abc import Callable
from pathlib import Path

PRIVATE_FILE_MODE = 0o600


def write_text_atomic(
    path: str | Path,
    text: str,
    *,
    encoding: str = "utf-8",
    create_parents: bool = True,
    before_replace: Callable[[], None] | None = None,
) -> tuple[int, int, int]:
    """Write ``text`` to ``path`` privately and atomically.

    The temporary file is created with ``mkstemp`` (O_EXCL, random name,
    0600), so a predictable name cannot be pre-created as a symlink to an
    unrelated file. It is flushed and fsynced before the replace, and the
    target directory is fsynced afterwards on a best-effort basis.

    ``before_replace`` runs with the finished temporary file in place and the
    target still untouched: a caller that must confirm the target did not
    change (see JsonFileStore) checks there instead of before the write, so
    the window between the check and the rename is one syscall. Raising
    leaves the target as it was and removes the temporary file.

    Returns the ``(inode, mtime_ns, size)`` identity of the installed file,
    captured from the temporary descriptor before the rename: stat-ing the
    path afterwards could record a concurrent writer's file instead.
    """
    target = Path(path)
    if create_parents:
        target.parent.mkdir(parents=True, exist_ok=True)
    # mkstemp appends a random suffix, so the prefix only has to identify the
    # file, not repeat the whole target name: a target at NAME_MAX (255 bytes
    # on Linux) would otherwise make the temporary name too long to create.
    descriptor, temporary_name = tempfile.mkstemp(
        dir=target.parent,
        prefix=f".{target.name[:32]}.",
        suffix=".tmp",
    )
    temporary = Path(temporary_name)
    try:
        try:
            handle = os.fdopen(descriptor, "w", encoding=encoding, newline="")
        except BaseException:
            with contextlib.suppress(OSError):
                os.close(descriptor)
            raise
        with handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
            info = os.fstat(handle.fileno())
        if before_replace is not None:
            before_replace()
        os.replace(temporary, target)
        _fsync_directory(target.parent)
    except BaseException:
        with contextlib.suppress(OSError):
            temporary.unlink()
        raise
    return (info.st_ino, info.st_mtime_ns, info.st_size)


def _fsync_directory(directory: Path) -> None:
    """Best-effort fsync of a directory so a rename survives a crash."""
    try:
        descriptor = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(descriptor)
    except OSError:
        pass
    finally:
        # A close error must not turn an already-completed replace into a
        # reported failure.
        with contextlib.suppress(OSError):
            os.close(descriptor)

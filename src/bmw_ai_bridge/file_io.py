"""Shared file I/O safety primitives: cross-process locks, atomic writes, safe child paths, and XML tag helper."""

from __future__ import annotations

import contextlib
import errno
import os
import re
import threading
import time
import uuid
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any


def xml_local_tag(tag: str) -> str:
    """Strips optional XML namespace `{uri}Tag` and returns lowercase local tag name."""
    return tag.split("}")[-1].lower()


@contextlib.contextmanager
def cross_process_file_lock(lock_path: Path, timeout_s: float = 10.0) -> Iterator[None]:
    """Advisory cross-process file lock using `msvcrt` (Windows) or `fcntl` (POSIX) (#149)."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    locked = False
    deadline = time.monotonic() + max(0.5, timeout_s)
    try:
        while True:
            try:
                if os.name == "nt":
                    import msvcrt
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    getattr(fcntl, "flock")(fd, getattr(fcntl, "LOCK_EX") | getattr(fcntl, "LOCK_NB"))
                locked = True
                break
            except OSError as exc:
                win_err = getattr(exc, "winerror", None)
                if os.name == "nt":
                    retryable = win_err in (32, 33, 5) or exc.errno in (errno.EACCES, errno.EDEADLK, errno.EAGAIN)
                else:
                    retryable = exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES, errno.EINTR)
                if not retryable:
                    raise
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Timed out waiting for file lock '{lock_path}'") from exc
                time.sleep(0.02)
        yield
    finally:
        if locked:
            try:
                if os.name == "nt":
                    import msvcrt
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    getattr(fcntl, "flock")(fd, getattr(fcntl, "LOCK_UN"))
            except OSError:
                pass
        try:
            os.close(fd)
        except OSError:
            pass


def atomic_write_file(
    target_path: Path,
    write_fn: Callable[[Path], Any],
    *,
    validate_fn: Callable[[Path], Any] | None = None,
    max_bytes: int | None = None,
    strict_fsync: bool = False,
) -> None:
    """Writes to a unique sibling temp file, optionally validates size/content, and atomically replaces `target_path`.

    When `strict_fsync=True`, flush/fsync errors are propagated instead of suppressed so callers can
    guarantee durable persistence before proceeding with irreversible operations.
    """
    target_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target_path.with_suffix(
        f"{target_path.suffix}.tmp.{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex[:6]}"
    )
    try:
        write_fn(tmp_path)
        if max_bytes is not None:
            tmp_size = tmp_path.stat().st_size
            if tmp_size > max_bytes:
                raise ValueError(
                    f"Resulting file '{target_path.name}' ({tmp_size} bytes) exceeds {max_bytes} byte safety limit; write aborted."
                )
        if validate_fn is not None:
            validate_fn(tmp_path)
        if strict_fsync:
            with tmp_path.open("rb+") as f_sync:
                f_sync.flush()
                os.fsync(f_sync.fileno())
        else:
            try:
                with tmp_path.open("rb+") as f_sync:
                    os.fsync(f_sync.fileno())
            except OSError:
                pass
        for attempt in range(5):
            try:
                os.replace(tmp_path, target_path)
                break
            except PermissionError:
                if attempt >= 4:
                    raise
                time.sleep(0.02 * (attempt + 1))
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def atomic_write_bytes(
    target_path: Path,
    data: bytes,
    *,
    max_bytes: int | None = None,
    strict_fsync: bool = False,
) -> None:
    """Atomically writes raw bytes to `target_path`."""
    if max_bytes is not None and len(data) > max_bytes:
        raise ValueError(
            f"Resulting file '{target_path.name}' ({len(data)} bytes) exceeds {max_bytes} byte safety limit; write aborted."
        )
    atomic_write_file(
        target_path,
        lambda p: p.write_bytes(data),
        max_bytes=max_bytes,
        strict_fsync=strict_fsync,
    )


def atomic_write_text(
    target_path: Path,
    text: str,
    *,
    encoding: str = "utf-8",
    max_bytes: int | None = None,
    strict_fsync: bool = False,
) -> None:
    """Atomically writes UTF-8 text to `target_path` without mangling CRLF line endings."""
    atomic_write_file(
        target_path,
        lambda p: p.write_text(text, encoding=encoding, newline=""),
        max_bytes=max_bytes,
        strict_fsync=strict_fsync,
    )


def atomic_write_text_durable(
    target_path: Path,
    text: str,
    *,
    encoding: str = "utf-8",
    max_bytes: int | None = None,
) -> None:
    """Durably and atomically writes text to `target_path` via a sibling temp file with strict fsync."""
    atomic_write_text(
        target_path,
        text,
        encoding=encoding,
        max_bytes=max_bytes,
        strict_fsync=True,
    )


def atomic_write_xml(
    target_path: Path,
    tree: ET.ElementTree[Any],
    *,
    max_bytes: int | None = None,
    verify_parse: bool = True,
    indent_space: str | None = None,
) -> None:
    """Atomically writes an ElementTree XML document with optional indentation, size limit, and round-trip parse check."""
    if indent_space is not None:
        ET.indent(tree, space=indent_space)
    atomic_write_file(
        target_path,
        lambda p: tree.write(p, encoding="utf-8", xml_declaration=True),
        validate_fn=(lambda p: ET.parse(p)) if verify_parse else None,
        max_bytes=max_bytes,
    )


_WIN_RESERVED_DEVICE_RE = re.compile(
    r"^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9\u00b9\u00b2\u00b3])$",
    re.IGNORECASE,
)


def resolve_safe_child_path(
    base_dir: Path,
    raw_filename: str,
    *,
    ensure_dir: bool = False,
    label: str = "file",
) -> Path:
    """Validates a plain filename (no traversal, separators, drive letters, ADS, control chars, or Windows reserved names) directly inside `base_dir`."""
    raw = (raw_filename or "").strip()
    if (
        not raw
        or raw.endswith(".")
        or any(ord(c) < 32 or ord(c) == 127 for c in (raw_filename or ""))
        or any(ch in raw for ch in ("/", "\\", ":", "..", "<", ">", '"', "|", "?", "*"))
        or _WIN_RESERVED_DEVICE_RE.fullmatch(raw.split(".", 1)[0].strip())
    ):
        raise ValueError(
            f"Invalid {label} filename '{raw_filename}': provide a plain filename, not a path."
        )
    if ensure_dir:
        base_dir.mkdir(parents=True, exist_ok=True)
    base_resolved = base_dir.resolve()
    target = (base_resolved / raw).resolve()
    if not target.is_relative_to(base_resolved) or target.parent != base_resolved:
        raise ValueError(f"{label.capitalize()} target path '{raw_filename}' escapes '{base_resolved}'.")
    return target

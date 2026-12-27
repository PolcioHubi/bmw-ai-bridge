"""Fail-closed artifact path validation, deterministic hashing, and immutable snapshot staging."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import tempfile
from collections.abc import Mapping
from pathlib import Path

from ..safety import sha256_file

_WIN_RESERVED_DEV_RE = re.compile(
    r"^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9\u00b9\u00b2\u00b3])$",
    re.IGNORECASE,
)

_MAX_SNAPSHOT_DIR_BYTES = 256 * 1024 * 1024


def _is_benign_cloud_reparse_tag(tag: int) -> bool:
    """Returns True ONLY for non-redirecting Windows Cloud Files / OneDrive placeholder reparse tags."""
    if not tag:
        return False
    # IO_REPARSE_TAG_CLOUD (0x9000001A..0x9000F01A) and IO_REPARSE_TAG_ONEDRIVE (0x80000021)
    return (tag & 0xFFFF0FFF) == 0x9000001A or tag == 0x80000021


def _is_reparse_point_path(p: Path) -> bool:
    if p.is_symlink() or getattr(p, "is_junction", lambda: False)():
        return True
    try:
        st = os.lstat(p)
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & 0x400:  # FILE_ATTRIBUTE_REPARSE_POINT
            tag = int(getattr(st, "st_reparse_tag", 0) or 0)
            if _is_benign_cloud_reparse_tag(tag):
                return False
            return True
    except OSError:
        pass
    return False


def _raise_oserror(exc: OSError) -> None:
    raise exc


def _assert_no_symlink_or_junction(p: Path, label: str = "artifact path") -> None:
    """Rejects unsafe path syntax (UNC/ADS/device/reserved), symlinks, junctions, and reparse points on leaf AND all ancestors."""
    raw = str(p)
    if not raw or "\0" in raw or "\r" in raw or "\n" in raw:
        raise OSError(f"Refusing invalid {label}: {p!r}")
    norm_raw = raw.replace("/", "\\")
    if norm_raw.startswith("\\\\"):
        raise OSError(f"Refusing UNC/Windows device/extended path {label}: {p}")
    # Reject NTFS Alternate Data Streams and drive-relative paths (`C:foo.xml`)
    colon_check = (
        norm_raw[2:]
        if (len(norm_raw) >= 3 and norm_raw[0].isalpha() and norm_raw[1] == ":" and norm_raw[2] == "\\")
        else norm_raw
    )
    if ":" in colon_check:
        raise OSError(f"Refusing NTFS ADS/colon path {label}: {p}")
    for part in norm_raw.split("\\"):
        stem = part.split(".", 1)[0].strip()
        if stem and _WIN_RESERVED_DEV_RE.fullmatch(stem):
            raise OSError(f"Refusing Windows reserved device name '{part}' in {label}: {p}")
    # Anchor relative paths via abspath (preserves symlinks/junctions while including CWD ancestors!)
    abs_p = Path(os.path.abspath(raw))
    if _is_reparse_point_path(abs_p):
        raise OSError(f"Refusing symlink/junction/reparse-point {label}: {p}")
    for anc in abs_p.parents:
        if _is_reparse_point_path(anc):
            raise OSError(f"Refusing {label} under symlink/junction/reparse-point ancestor '{anc}': {p}")


def _iter_bounded_dir_entries(
    root: Path,
    *,
    max_bytes: int | None = None,
) -> tuple[list[Path], list[Path]]:
    """Shared bounded deterministic directory walker used by BOTH preview hashing (`safe_file_sha`) and snapshot
    copying (`_snapshot_dir_recursive`) so oversized (>256 MiB) directories fail at preview before plan registration (P2-08)."""
    limit = _MAX_SNAPSHOT_DIR_BYTES if max_bytes is None else int(max_bytes)
    dir_entries: list[Path] = []
    file_entries: list[Path] = []
    total_bytes = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=_raise_oserror):
        dp = Path(dirpath)
        dirnames.sort(key=str.lower)
        for dn in dirnames:
            sub = dp / dn
            if _is_reparse_point_path(sub):
                raise OSError(f"Refusing symlink/junction/reparse-point inside artifact directory: {sub}")
            dir_entries.append(sub)
        for fn in sorted(filenames, key=str.lower):
            fp = dp / fn
            if _is_reparse_point_path(fp):
                raise OSError(f"Refusing symlink/reparse-point file inside artifact directory: {fp}")
            total_bytes += fp.stat().st_size
            if total_bytes > limit:
                raise OSError(
                    f"Artifact directory '{root}' exceeds {limit} byte ({limit / (1024 * 1024):.1f} MiB) snapshot limit."
                )
            file_entries.append(fp)
    file_entries.sort(key=lambda c: c.relative_to(root).as_posix().lower())
    return dir_entries, file_entries


def safe_file_sha(path_str: str) -> str:
    """Computes deterministic SHA-256 of a file OR recursive directory tree (fail-closed: raises OSError on unreadable files, symlinks/junctions, or >256 MiB trees)."""
    if not path_str:
        return ""
    p = Path(path_str)
    _assert_no_symlink_or_junction(p, "artifact path")
    if not p.exists():
        return ""
    if p.is_file():
        return sha256_file(p)
    if p.is_dir():
        h = hashlib.sha256()
        h.update(b"DIR_V1\n")
        _dirs, file_entries = _iter_bounded_dir_entries(p)
        for child in file_entries:
            rel = child.relative_to(p).as_posix()
            h.update(rel.encode("utf-8"))
            h.update(b"=")
            h.update(sha256_file(child).encode("ascii"))
            h.update(b"\n")
        return f"dir:{h.hexdigest()}"
    raise OSError(f"Unsupported artifact path type: {path_str}")


def _snapshot_dir_recursive(src: Path, dst_dir: Path) -> None:
    """Copies an artifact directory tree into an immutable staging slot, rejecting symlinks/reparse points and >256 MiB trees (re-checked at copy time)."""
    dst_dir.mkdir(parents=True, exist_ok=True)
    limit = _MAX_SNAPSHOT_DIR_BYTES
    dir_entries, file_entries = _iter_bounded_dir_entries(src, max_bytes=limit)
    for sub in dir_entries:
        (dst_dir / sub.relative_to(src)).mkdir(parents=True, exist_ok=True)
    copied_bytes = 0
    for fp in file_entries:
        if _is_reparse_point_path(fp):
            raise OSError(f"Refusing symlink/reparse-point file inside artifact directory: {fp}")
        rel = fp.relative_to(src)
        target_f = dst_dir / rel
        target_f.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(fp, target_f, follow_symlinks=False)
        copied_bytes += target_f.stat().st_size
        if copied_bytes > limit:
            raise OSError(
                f"Artifact directory '{src}' grew past {limit} byte ({limit / (1024 * 1024):.1f} MiB) snapshot limit during copy."
            )


def snapshot_file_artifacts(
    artifact_paths: Mapping[str, str | list[str]],
    stage_dir: Path,
) -> tuple[dict[str, str], dict[str, list[str]], dict[str, str]]:
    """Copies all referenced single-file, directory, and list artifacts into `stage_dir`."""
    snaps: dict[str, str] = {}
    snap_lists: dict[str, list[str]] = {}
    path_map: dict[str, str] = {}
    for key_idx, key in enumerate(sorted(artifact_paths)):
        val = artifact_paths[key]
        if not val:
            continue
        safe_key = "".join(ch if ch.isalnum() or ch in "_-" else "_" for ch in key) or "art"
        if isinstance(val, list):
            cleaned = [str(x) for x in val if str(x)]
            out_list: list[str] = []
            for idx_f, raw_item in enumerate(cleaned):
                src = Path(raw_item)
                _assert_no_symlink_or_junction(src, "artifact path")
                if not src.exists():
                    raise OSError(f"Artifact path does not exist or is unsupported: {raw_item}")
                slot_dir = stage_dir / f"{key_idx}_{safe_key}_{idx_f}"
                if src.is_file():
                    slot_dir.mkdir(parents=True, exist_ok=True)
                    dst = slot_dir / src.name
                    shutil.copyfile(src, dst, follow_symlinks=False)
                    out_list.append(str(dst))
                    path_map[raw_item] = str(dst)
                elif src.is_dir():
                    dst_dir = slot_dir / src.name
                    _snapshot_dir_recursive(src, dst_dir)
                    out_list.append(str(dst_dir))
                    path_map[raw_item] = str(dst_dir)
                else:
                    raise OSError(f"Artifact path does not exist or is unsupported: {raw_item}")
            if out_list:
                snap_lists[key] = out_list
            continue
        raw_s = str(val)
        if not raw_s:
            continue
        src = Path(raw_s)
        _assert_no_symlink_or_junction(src, "artifact path")
        if not src.exists():
            raise OSError(f"Artifact path does not exist or is unsupported: {raw_s}")
        slot_dir = stage_dir / f"{key_idx}_{safe_key}"
        if src.is_file():
            slot_dir.mkdir(parents=True, exist_ok=True)
            dst = slot_dir / src.name
            shutil.copyfile(src, dst, follow_symlinks=False)
            snaps[key] = str(dst)
            path_map[raw_s] = str(dst)
        elif src.is_dir():
            dst_dir = slot_dir / src.name
            _snapshot_dir_recursive(src, dst_dir)
            snaps[key] = str(dst_dir)
            path_map[raw_s] = str(dst_dir)
        else:
            raise OSError(f"Artifact path does not exist or is unsupported: {raw_s}")
    return snaps, snap_lists, path_map


def cleanup_snapshot_dir(stage_dir: Path | None, *, keep: bool = False) -> None:
    """Removes a temporary artifact staging directory unless retained for an unresolved latch."""
    if stage_dir is not None and not keep:
        shutil.rmtree(stage_dir, ignore_errors=True)


def capture_artifact_snapshots(
    artifact_paths: Mapping[str, str | list[str]],
) -> tuple[Path | None, dict[str, str], dict[str, list[str]], dict[str, str]]:
    """Creates a private immutable staging directory and snapshots all artifacts into it (cleans up on failure)."""
    if not artifact_paths:
        return None, {}, {}, {}
    stage_dir = Path(tempfile.mkdtemp(prefix="bmw_verified_"))
    try:
        snaps, snap_lists, path_map = snapshot_file_artifacts(artifact_paths, stage_dir)
        return stage_dir, snaps, snap_lists, path_map
    except BaseException:
        cleanup_snapshot_dir(stage_dir, keep=False)
        raise

"""E-Sys batch .properties target binding, snapshot rewriting, and safe export path validation."""

from __future__ import annotations

import re
from pathlib import Path

from ..clients.esys.properties import escape_java_prop_str
from ..file_io import atomic_write_file
from ..vin_policy import compare_vins
from .transport import _parse_host_and_port


_CONFIG_TEXT_SUFFIXES = {".properties", ".config", ".cfg", ".conf", ".ini", ".txt", ""}


def _unescape_java_prop(s: str) -> str:
    """Unescapes Java Properties escape sequences (\\t, \\n, \\r, \\f, \\uXXXX, \\:, \\=, \\\\, etc.)."""
    out: list[str] = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "\\" and i + 1 < n:
            nxt = s[i + 1]
            if nxt == "t":
                out.append("\t")
                i += 2
            elif nxt == "n":
                out.append("\n")
                i += 2
            elif nxt == "r":
                out.append("\r")
                i += 2
            elif nxt == "f":
                out.append("\f")
                i += 2
            elif nxt == "u" and i + 6 <= n and re.fullmatch(r"[0-9a-fA-F]{4}", s[i + 2 : i + 6]):
                code = int(s[i + 2 : i + 6], 16)
                # P2-07: Combine UTF-16 surrogate pairs (\uD800..\uDBFF followed by \uDC00..\uDFFF)
                if (
                    0xD800 <= code <= 0xDBFF
                    and i + 12 <= n
                    and s[i + 6 : i + 8] == "\\u"
                    and re.fullmatch(r"[0-9a-fA-F]{4}", s[i + 8 : i + 12])
                ):
                    low = int(s[i + 8 : i + 12], 16)
                    if 0xDC00 <= low <= 0xDFFF:
                        cp = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)
                        out.append(chr(cp))
                        i += 12
                        continue
                out.append(chr(code))
                i += 6
            else:
                out.append(nxt)
                i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _iter_java_prop_kvs(text: str) -> list[tuple[str, str]]:
    """Parses Java Properties text matching java.util.Properties.load (line continuations, = / : / whitespace delimiters, escapes)."""
    logical_lines: list[str] = []
    buf = ""
    # java.util.Properties.load treats ONLY \r\n, \n, \r as line terminators (NOT \f, which is a key/value whitespace delimiter!)
    for raw_line in re.split(r"\r\n|\n|\r", text):
        part = raw_line.lstrip(" \t\f")
        if not buf and (not part or part[0] in ("#", "!")):
            continue
        # Count trailing backslashes to detect logical-line continuation
        bs = 0
        idx = len(part) - 1
        while idx >= 0 and part[idx] == "\\":
            bs += 1
            idx -= 1
        if bs % 2 == 1:
            buf += part[:-1]
            continue
        logical_lines.append(buf + part)
        buf = ""
    if buf:
        logical_lines.append(buf)

    pairs: list[tuple[str, str]] = []
    for line in logical_lines:
        kv = _split_java_prop_kv(line)
        if kv is not None:
            pairs.append(kv)
    return pairs


def _split_java_prop_kv(line: str) -> tuple[str, str] | None:
    """Splits a logical Java Properties line on first unescaped '=', ':', or whitespace (' ', '\\t', '\\f') and unescapes key/value."""
    st = line.lstrip(" \t\f")
    if not st or st.startswith(("#", "!")):
        return None
    n = len(st)
    i = 0
    escaped = False
    while i < n:
        ch = st[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if ch == "\\":
            escaped = True
            i += 1
            continue
        if ch in ("=", ":", " ", "\t", "\f"):
            break
        i += 1
    raw_k = st[:i]
    j = i
    # Skip whitespace before optional '=' or ':' delimiter, then skip whitespace after delimiter
    while j < n and st[j] in (" ", "\t", "\f"):
        j += 1
    if j < n and st[j] in ("=", ":"):
        j += 1
        while j < n and st[j] in (" ", "\t", "\f"):
            j += 1
    raw_v = st[j:]
    k = _unescape_java_prop(raw_k)
    v = _unescape_java_prop(raw_v).strip()
    if not k:
        return None
    return k, v


def _is_esys_config_candidate(p: Path, *, inspect_all_text: bool = False) -> bool:
    if not p.is_file():
        return False
    suf = p.suffix.lower()
    if suf in _CONFIG_TEXT_SUFFIXES:
        return True
    # Java java.util.Properties.load() ignores filename extensions -> when inspect_all_text=True,
    # NEVER skip files just because they end in .xml / .bin / etc.!
    if inspect_all_text:
        return True
    return False


def _is_esys_config_file(p: Path, *, inspect_all_text: bool = False) -> bool:
    if not _is_esys_config_candidate(p, inspect_all_text=inspect_all_text):
        return False
    try:
        size = p.stat().st_size
    except OSError:
        return False
    if size <= 0 or size > 2 * 1024 * 1024:
        return False
    return True


def _resolve_existing_path_candidates(raw: str, *base_dirs: Path | None) -> Path | None:
    """Resolves a path token matching E-Sys runtime CWD semantics: relative paths check base_dirs (e.g. esys_home) FIRST before process CWD.

    Propagates `PermissionError` fail-closed while ignoring syntax-invalid non-path tokens.
    """
    p = Path(raw)
    if p.is_absolute():
        try:
            return p if p.exists() else None
        except PermissionError:
            raise
        except OSError:
            return None
    # Relative path: check explicit base_dirs (esys_home / config parent) FIRST so validation ALWAYS inspects
    # the exact same file that E-Sys (cwd=esys_home) will open, never shadowed by MCP process CWD!
    for bd in base_dirs:
        if bd is not None:
            cand = bd / p
            try:
                if cand.exists():
                    return cand
            except PermissionError:
                raise
            except OSError:
                continue
    try:
        if p.exists():
            return p
    except PermissionError:
        raise
    except OSError:
        return None
    return None


_BATCH_OUTPUT_FLAGS = frozenset({"-out", "-file", "-dir", "-trace", "-log"})


def _iter_input_token_indices(tokens: list[str], *, cmd_lower: str = "") -> set[int]:
    """Returns indices of CLI tokens that are input arguments (excluding output flags and `-setLogPath` target)."""
    input_indices: set[int] = set()
    skip_next = False
    for idx, tok in enumerate(tokens):
        s = str(tok or "").strip()
        if skip_next:
            skip_next = False
            continue
        if idx == 0 and cmd_lower == "-setlogpath":
            continue
        if s.lower() in _BATCH_OUTPUT_FLAGS:
            skip_next = True
            continue
        if not s or s.startswith("-"):
            continue
        input_indices.add(idx)
    return input_indices


def _read_esys_config_text_strict(p: Path) -> str:
    """Reads an E-Sys config/.properties file fail-closed (no silent OSError swallowing; enforces 2 MiB cap)."""
    size = p.stat().st_size
    if size > 2 * 1024 * 1024:
        raise ValueError(
            f"Properties file '{p.name}' ({size} bytes) exceeds 2 MiB safety limit for dependency inspection."
        )
    if size <= 0:
        return ""
    return p.read_bytes().decode("latin-1")


def _collect_properties_dependency_map(
    tokens: list[str],
    *,
    inspect_all_text: bool = False,
    base_dir: Path | None = None,
    extra_base_dirs: tuple[Path | None, ...] = (),
    cmd_lower: str = "",
) -> dict[str, list[str]]:
    """Collects an explicit map `{properties_path: [required_input_dep_paths...]}` fail-closed on I/O errors (P0-05).

    Skips output flag arguments (`-out`, `-file`, `-dir`, `-trace`, `-log`, `-setLogPath`) so output paths
    are never treated as input dependencies or rewritten into ephemeral snapshot directories.
    """
    dep_map: dict[str, list[str]] = {}
    search_bases = (base_dir, *extra_base_dirs)
    input_indices = _iter_input_token_indices(tokens, cmd_lower=cmd_lower)
    for idx in sorted(input_indices):
        s = str(tokens[idx] or "").strip()
        p = _resolve_existing_path_candidates(s, *search_bases)
        if p is None or not _is_esys_config_candidate(p, inspect_all_text=inspect_all_text):
            continue
        raw_text = _read_esys_config_text_strict(p)
        deps: list[str] = []
        if raw_text:
            for _, raw_v in _iter_java_prop_kvs(raw_text):
                for part in raw_v.split(";"):
                    pv = part.strip()
                    if not pv or pv.startswith(("tcp://", "http://", "https://")):
                        continue
                    sub_p = _resolve_existing_path_candidates(pv, p.parent, *search_bases)
                    if sub_p is not None:
                        sub_s = str(sub_p)
                        if sub_s not in deps:
                            deps.append(sub_s)
        dep_map[str(p)] = deps
    return dep_map


def _collect_existing_artifact_paths(
    tokens: list[str],
    *,
    inspect_all_text: bool = False,
    base_dir: Path | None = None,
    extra_base_dirs: tuple[Path | None, ...] = (),
    cmd_lower: str = "",
) -> dict[str, str]:
    """Extracts existing input file/directory paths from CLI argument lists (skipping output flags so outputs are never snapshotted into ephemeral stage dirs).

    Fail-closed on `.properties` read/stat I/O errors (P0-05): never silently skips nested dependencies.
    """
    out: dict[str, str] = {}
    search_bases = (base_dir, *extra_base_dirs)
    input_indices = _iter_input_token_indices(tokens, cmd_lower=cmd_lower)
    for idx in sorted(input_indices):
        s = str(tokens[idx] or "").strip()
        p = _resolve_existing_path_candidates(s, *search_bases)
        if p is not None:
            out[f"arg_path_{idx}"] = str(p)
            if _is_esys_config_candidate(p, inspect_all_text=inspect_all_text):
                raw_text = _read_esys_config_text_strict(p)
                if raw_text:
                    for ln_idx, (_, raw_v) in enumerate(_iter_java_prop_kvs(raw_text)):
                        for sub_idx, part in enumerate(raw_v.split(";")):
                            pv = part.strip()
                            if not pv or pv.startswith(("tcp://", "http://", "https://")):
                                continue
                            sub_p = _resolve_existing_path_candidates(pv, p.parent, *search_bases)
                            if sub_p is not None:
                                out[f"prop_{idx}_{ln_idx}_{sub_idx}"] = str(sub_p)
    return out


def _escape_java_prop_str(s: str, *, is_key: bool = False) -> str:
    """Escapes a string safely for java.util.Properties.load() via shared UTF-16 surrogate encoder (P2-07)."""
    return escape_java_prop_str(s, is_key=is_key)


def _count_trailing_backslashes(line: str) -> int:
    n = 0
    for ch in reversed(line):
        if ch == "\\":
            n += 1
        else:
            break
    return n


def _rewrite_snapshotted_properties_files(
    snap_tokens: list[str],
    path_map: dict[str, str],
    *,
    inspect_all_text: bool = False,
    base_dirs: tuple[Path | None, ...] = (),
    cmd_lower: str = "",
    expected_dependencies: dict[str, list[str]] | None = None,
) -> dict[str, list[tuple[str, str]]]:
    """Rewrites nested file path values inside snapshotted .properties copies to point at their verified snapshot copies (closes nested TOCTOU, P0-05).

    Properly handles Java .properties backslash continuation lines, resolves relative nested paths against the ORIGINAL
    .properties parent directory (via inverse path_map), escapes backslashes/controls on keys AND all value parts,
    writes atomically (sibling temp file + `os.replace`), and reads the rewritten file back to verify every target
    input path points to its verified snapshot copy rather than original paths. Fail-closed on any I/O or verification error.
    """
    if not path_map:
        if expected_dependencies and any(expected_dependencies.values()):
            raise RuntimeError(
                "Snapshotted .properties dependencies cannot be verified with an empty snapshot path_map."
            )
        return {}
    # Map snapshotted resolved path -> original Path (so relative nested paths resolve against original parent dir!)
    snap_to_orig: dict[str, Path] = {}
    raw_snap_to_orig: dict[str, Path] = {}
    resolved_path_map: dict[str, str] = {}
    for orig_k, snap_v in path_map.items():
        if not orig_k or not snap_v:
            continue
        raw_snap_to_orig[snap_v] = Path(orig_k)
        try:
            s_res = str(Path(snap_v).resolve())
            snap_to_orig[s_res] = Path(orig_k)
        except OSError:
            pass
        resolved_path_map[orig_k] = snap_v
        try:
            resolved_path_map[str(Path(orig_k).resolve())] = snap_v
        except OSError:
            pass

    # Normalize expected_dependencies by both raw and resolved original .properties path
    norm_expected_deps: dict[str, list[str]] = {}
    if expected_dependencies:
        for orig_prop_s, deps in expected_dependencies.items():
            norm_expected_deps[orig_prop_s] = list(deps)
            try:
                norm_expected_deps[str(Path(orig_prop_s).resolve())] = list(deps)
            except OSError:
                pass

    verified_rewrites: dict[str, list[tuple[str, str]]] = {}
    input_indices = _iter_input_token_indices(snap_tokens, cmd_lower=cmd_lower)
    for idx in sorted(input_indices):
        s = str(snap_tokens[idx] or "").strip()
        p = Path(s)
        is_known_snap = s in raw_snap_to_orig
        p_res = ""
        if is_known_snap:
            p_res = str(p.resolve())
        else:
            try:
                p_res = str(p.resolve())
            except OSError:
                continue
            is_known_snap = p_res in snap_to_orig
        if not is_known_snap:
            continue
        if not p.is_file():
            raise FileNotFoundError(f"Snapshotted properties file is missing or not a regular file: '{p}'")
        if not _is_esys_config_candidate(p, inspect_all_text=inspect_all_text):
            continue

        orig_prop = snap_to_orig.get(p_res) or raw_snap_to_orig[s]
        orig_prop_parent = orig_prop.parent
        raw_prop_text = _read_esys_config_text_strict(p)
        raw_lines = [m.group(0) for m in re.finditer(r"[^\r\n]+(?:\r\n|\n|\r)?|(?:\r\n|\n|\r)", raw_prop_text)]

        # Group physical lines into logical Java .properties entries (matching java.util.Properties.load:
        # split ONLY on \r\n|\n|\r, NEVER continue comment '#'/'!' or blank lines on trailing '\')
        logical_entries: list[tuple[list[str], str]] = []
        i_ln = 0
        while i_ln < len(raw_lines):
            chunk = [raw_lines[i_ln]]
            stripped_body = raw_lines[i_ln].rstrip("\r\n")
            first_non_ws = stripped_body.lstrip(" \t\f")
            if not first_non_ws or first_non_ws[0] in ("#", "!"):
                logical_entries.append((chunk, stripped_body))
                i_ln += 1
                continue
            joined = stripped_body
            while _count_trailing_backslashes(stripped_body) % 2 == 1 and i_ln + 1 < len(raw_lines):
                i_ln += 1
                chunk.append(raw_lines[i_ln])
                stripped_body = raw_lines[i_ln].rstrip("\r\n")
                joined = joined[:-1] + stripped_body.lstrip(" \t\f")
            logical_entries.append((chunk, joined))
            i_ln += 1

        changed = False
        new_lines: list[str] = []
        expected_entries: list[tuple[str, dict[int, tuple[str, str]]]] = []
        seen_snap_targets: set[str] = set()
        for chunk, logical_line in logical_entries:
            kv = _split_java_prop_kv(logical_line)
            if kv is None:
                new_lines.extend(chunk)
                continue
            k_name, v_val = kv
            if not v_val or v_val.startswith(("tcp://", "http://", "https://")):
                new_lines.extend(chunk)
                expected_entries.append((k_name, {}))
                continue
            parts = v_val.split(";")
            new_parts: list[str] = []
            line_changed = False
            entry_expected: dict[int, tuple[str, str]] = {}
            for part_idx, part in enumerate(parts):
                pv = part.strip()
                if not pv or pv.startswith(("tcp://", "http://", "https://")):
                    new_parts.append(_escape_java_prop_str(part, is_key=False))
                    continue
                repl = ""
                if pv in resolved_path_map:
                    repl = resolved_path_map[pv]
                else:
                    cand = _resolve_existing_path_candidates(pv, orig_prop_parent, *base_dirs)
                    if cand is not None:
                        repl = resolved_path_map.get(str(cand), "")
                        if not repl:
                            cand_res = str(cand.resolve())
                            repl = resolved_path_map.get(cand_res, "")
                            if not repl and cand_res in snap_to_orig:
                                repl = str(cand)
                        if not repl:
                            raise RuntimeError(
                                f"Snapshotted properties file '{p.name}' key '{k_name}' references unverified "
                                f"input path '{pv}' (resolved to '{cand}') missing from verified snapshot map."
                            )
                if repl:
                    entry_expected[part_idx] = (pv, repl)
                    seen_snap_targets.add(repl)
                    try:
                        seen_snap_targets.add(str(Path(repl).resolve()))
                    except OSError:
                        pass
                    if repl != pv:
                        new_parts.append(_escape_java_prop_str(repl, is_key=False))
                        line_changed = True
                    else:
                        new_parts.append(_escape_java_prop_str(part, is_key=False))
                else:
                    new_parts.append(_escape_java_prop_str(part, is_key=False))
            expected_entries.append((k_name, entry_expected))
            if line_changed:
                last_raw = chunk[-1]
                if last_raw.endswith("\r\n"):
                    eol = "\r\n"
                elif last_raw.endswith("\n"):
                    eol = "\n"
                elif last_raw.endswith("\r"):
                    eol = "\r"
                else:
                    eol = ""
                new_lines.append(f"{_escape_java_prop_str(k_name, is_key=True)} = {';'.join(new_parts)}{eol}")
                changed = True
            else:
                new_lines.extend(chunk)

        # Verify all plan-time required dependencies for this .properties file are mapped and rewritten
        req_deps = norm_expected_deps.get(str(orig_prop))
        if req_deps is None:
            try:
                req_deps = norm_expected_deps.get(str(orig_prop.resolve()))
            except OSError:
                req_deps = None
        if req_deps:
            for dep_orig in req_deps:
                dep_snap = resolved_path_map.get(dep_orig)
                if not dep_snap:
                    try:
                        dep_snap = resolved_path_map.get(str(Path(dep_orig).resolve()))
                    except OSError:
                        dep_snap = None
                if not dep_snap:
                    raise RuntimeError(
                        f"Required input dependency '{dep_orig}' of properties file '{p.name}' "
                        "is missing from verified snapshot map."
                    )
                dep_snap_res = str(Path(dep_snap).resolve())
                if dep_snap not in seen_snap_targets and dep_snap_res not in seen_snap_targets:
                    raise RuntimeError(
                        f"Required input dependency '{dep_orig}' (snapshot '{dep_snap}') was not bound "
                        f"during rewrite of properties file '{p.name}'."
                    )

        if changed:
            payload_bytes = "".join(new_lines).encode("latin-1")
            atomic_write_file(p, lambda tmp: tmp.write_bytes(payload_bytes))

        # Read back and verify every target input path points to its verified snapshot copy (P0-05)
        has_expected_paths = any(bool(ep) for _, ep in expected_entries)
        if changed or has_expected_paths:
            verify_text = _read_esys_config_text_strict(p)
            verify_kvs = _iter_java_prop_kvs(verify_text)
            if len(verify_kvs) != len(expected_entries):
                raise RuntimeError(
                    f"Post-write verification failed for '{p.name}': expected {len(expected_entries)} entries, "
                    f"read back {len(verify_kvs)}."
                )
            file_verified: list[tuple[str, str]] = []
            for (act_k, act_v), (exp_k, exp_parts) in zip(verify_kvs, expected_entries):
                if act_k != exp_k:
                    raise RuntimeError(
                        f"Post-write verification failed for '{p.name}': expected key '{exp_k}', got '{act_k}'."
                    )
                if not exp_parts:
                    continue
                act_parts = [pt.strip() for pt in act_v.split(";")]
                for p_idx, (orig_ref, exp_snap) in exp_parts.items():
                    if p_idx >= len(act_parts):
                        raise RuntimeError(
                            f"Post-write verification failed for '{p.name}' key '{act_k}': "
                            f"missing path part at index {p_idx}."
                        )
                    act_val = act_parts[p_idx]
                    act_p = Path(act_val)
                    exp_p = Path(exp_snap)
                    if act_val != exp_snap and act_p.resolve() != exp_p.resolve():
                        raise RuntimeError(
                            f"Post-write verification failed for '{p.name}' key '{act_k}'[{p_idx}]: "
                            f"expected snapshot '{exp_snap}', got '{act_val}'."
                        )
                    if not act_p.exists():
                        raise FileNotFoundError(
                            f"Post-write verification failed for '{p.name}' key '{act_k}'[{p_idx}]: "
                            f"verified snapshot path does not exist: '{act_val}'."
                        )
                    if orig_ref != exp_snap:
                        orig_cand = _resolve_existing_path_candidates(orig_ref, orig_prop_parent, *base_dirs)
                        if orig_cand is not None and orig_cand.resolve() != exp_p.resolve():
                            if act_p.resolve() == orig_cand.resolve():
                                raise RuntimeError(
                                    f"Post-write verification failed for '{p.name}' key '{act_k}'[{p_idx}]: "
                                    f"path still points to original file '{orig_cand}' instead of snapshot '{exp_snap}'."
                                )
                    file_verified.append((act_k, act_val))
            verified_rewrites[str(p)] = file_verified

    return verified_rewrites


def _validate_properties_target_binding(
    tokens: list[str],
    *,
    expected_vin: str,
    expected_ip: str,
    expected_port: int | None = None,
    base_dir: Path | None = None,
    extra_base_dirs: tuple[Path | None, ...] = (),
    require_bound_target: bool = False,
) -> str | None:
    """Verifies any .properties/.config/.cfg file passed to NO_CONNECTION_FLAG_COMMANDS cannot redirect URL (host or port) or GATEWAY_VIN away from the verified vehicle.

    Fail-closed on oversized (>2 MiB) or unreadable config files, blocks wildcard `AUTODETECT`/`AUTO` whenever
    target binding (VIN or IP) is known, and when `require_bound_target=True` requires at least one verified
    URL or GATEWAY_VIN entry so omitted/empty keys cannot fall back to E-Sys AUTODETECT (RT-5).
    """
    exp_vin = (expected_vin or "").strip().upper()
    exp_host, exp_ip_port = _parse_host_and_port(expected_ip)
    eff_exp_port = (
        exp_ip_port
        if (exp_ip_port is not None and exp_ip_port > 0)
        else (expected_port if expected_port is not None else 6801)
    )
    search_bases = (base_dir, *extra_base_dirs)
    saw_verified_url = False
    saw_verified_vin = False
    _url_conn_modes = frozenset({"gateway_url", "icom_ethernet", "icom_d_can", "icom_vcpi"})
    for tok in tokens:
        s = str(tok or "").strip()
        if not s or s.startswith("-"):
            continue
        p = _resolve_existing_path_candidates(s, *search_bases)
        if p is None or not _is_esys_config_candidate(p, inspect_all_text=True):
            continue
        try:
            size = p.stat().st_size
        except OSError as exc:
            return f"Properties file '{p.name}' cannot be inspected for target binding (stat failed: {exc}); refusing execution."
        if size > 2 * 1024 * 1024:
            return (
                f"Properties file '{p.name}' ({size} bytes) exceeds 2 MiB safety limit for target-binding inspection; "
                "refusing unverified E-Sys config file."
            )
        if size <= 0:
            continue
        try:
            raw_text = p.read_bytes().decode("latin-1")
        except OSError as exc:
            return f"Properties file '{p.name}' could not be read for target-binding inspection ({exc}); refusing execution."
        # Preserve exact case-sensitive Java Properties last-key-wins semantics (java.util.Properties / Hashtable is case-sensitive!)
        exact_props: dict[str, str] = {}
        for k_raw, v_raw in _iter_java_prop_kvs(raw_text):
            exact_props[k_raw] = v_raw
        target_variants: dict[str, list[tuple[str, str]]] = {}
        for k_exact, val in exact_props.items():
            ku = k_exact.strip().upper()
            if ku in ("URL", "GATEWAY_VIN", "VIN", "CONNECTION"):
                if k_exact != k_exact.strip():
                    return (
                        f"Properties file '{p.name}' uses whitespace-padded target key {k_exact!r} for '{ku}'; "
                        "refusing execution (fail-closed)."
                    )
                target_variants.setdefault(ku, []).append((k_exact, val))
        for ku, variants in target_variants.items():
            if len(variants) > 1:
                names = [v[0] for v in variants]
                return (
                    f"Properties file '{p.name}' defines ambiguous mixed-case duplicate '{ku}' keys {names}; "
                    "refusing execution (fail-closed)."
                )
        file_verified_url = False
        file_verified_vin = False
        file_conn_mode = ""
        for k_exact, val in exact_props.items():
            ku = k_exact.upper()
            if ku == "CONNECTION" and val:
                if k_exact != "CONNECTION" and require_bound_target:
                    return (
                        f"Properties file '{p.name}' uses non-uppercase key '{k_exact}' instead of exact 'CONNECTION' "
                        "(Java Properties is case-sensitive); refusing unbound AUTODETECT execution."
                    )
                if k_exact == "CONNECTION":
                    file_conn_mode = val.strip().lower()
            if ku == "URL" and val:
                vu_url = val.strip().upper()
                if vu_url in ("AUTODETECT", "AUTO"):
                    return (
                        f"Properties file '{p.name}' sets URL='{val}', which bypasses arbiter-locked target IP binding "
                        f"('{exp_host or 'unbound'}'); specify exact gateway URL."
                    )
                host, port = _parse_host_and_port(val)
                if not exp_host:
                    return (
                        f"Properties file '{p.name}' specifies explicit URL '{val}', but no verified vehicle target IP "
                        "(expected_ip) is bound; pass enet_ip or connect to the vehicle first."
                    )
                if not host or host != exp_host:
                    return f"Properties file '{p.name}' URL host '{host}' does not match verified vehicle target '{exp_host}'."
                if port is not None and port != eff_exp_port:
                    return (
                        f"Properties file '{p.name}' URL port '{port}' does not match expected vehicle gateway port '{eff_exp_port}'."
                    )
                if k_exact == "URL":
                    file_verified_url = True
                    saw_verified_url = True
                elif require_bound_target:
                    return (
                        f"Properties file '{p.name}' uses non-uppercase key '{k_exact}' instead of exact 'URL' "
                        "(Java Properties is case-sensitive); refusing unbound AUTODETECT execution."
                    )
            if ku in ("GATEWAY_VIN", "VIN") and val:
                vu = val.strip().upper().split("_DIAGADR", 1)[0].strip()
                if vu in ("AUTODETECT", "AUTO"):
                    return (
                        f"Properties file '{p.name}' sets {ku}='{val}', which bypasses arbiter-locked target VIN binding "
                        f"('{exp_vin or 'unbound'}'); specify exact 17-char verified vehicle VIN."
                    )
                if not exp_vin:
                    return (
                        f"Properties file '{p.name}' specifies explicit {ku}='{val}', but no verified vehicle VIN is bound."
                    )
                if compare_vins(vu, exp_vin) != "same_vehicle":
                    return (
                        f"Properties file '{p.name}' {ku}='{val}' must match exact 17-char verified vehicle VIN '{exp_vin}'."
                    )
                if k_exact == "GATEWAY_VIN":
                    file_verified_vin = True
                    saw_verified_vin = True
                elif ku == "GATEWAY_VIN" and require_bound_target:
                    return (
                        f"Properties file '{p.name}' uses non-uppercase key '{k_exact}' instead of exact 'GATEWAY_VIN' "
                        "(Java Properties is case-sensitive); refusing unbound AUTODETECT execution."
                    )
        if require_bound_target and file_conn_mode:
            if file_conn_mode == "vin" and not file_verified_vin:
                return (
                    f"Properties file '{p.name}' sets CONNECTION=vin without exact verified GATEWAY_VIN "
                    f"(expected_vin='{exp_vin}'); refusing unbound AUTODETECT execution."
                )
            if file_conn_mode in _url_conn_modes and not file_verified_url:
                return (
                    f"Properties file '{p.name}' sets CONNECTION={file_conn_mode} without exact verified URL "
                    f"(expected_ip='{exp_host}'); refusing unbound AUTODETECT execution."
                )
            if file_conn_mode != "vin" and file_conn_mode not in _url_conn_modes:
                return (
                    f"Properties file '{p.name}' uses unsupported CONNECTION='{file_conn_mode}'; "
                    "refusing unbound AUTODETECT execution."
                )
    if require_bound_target and not (saw_verified_url or saw_verified_vin):
        return (
            "Properties configuration for standalone live command omits explicit verified URL or GATEWAY_VIN "
            f"(expected_ip='{exp_host}', expected_vin='{exp_vin}'); refusing unbound AUTODETECT execution."
        )
    return None


_WIN_RESERVED_DEVICE_RE = re.compile(
    r"^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9\u00b9\u00b2\u00b3])$",
    re.IGNORECASE,
)


def _has_windows_reserved_device_component(raw_path: str) -> str | None:
    """Returns the offending Windows DOS device name if any path segment is reserved (e.g. NUL, CON, PRN.txt, COM1.log)."""
    parts = [p for p in re.split(r"[\\/]+", str(raw_path or "")) if p and p not in (".", "..")]
    for idx, part in enumerate(parts):
        # Skip leading Windows drive specifier (e.g. 'C:')
        if idx == 0 and len(part) == 2 and part[1] == ":" and part[0].isalpha():
            continue
        cleaned = part.rstrip(" .")
        if not cleaned:
            continue
        base = cleaned.split(".", 1)[0]
        if _WIN_RESERVED_DEVICE_RE.fullmatch(base):
            return part
    return None


def _resolve_safe_export_path(
    raw_path: str,
    exports_dir: Path,
    *,
    allowed_exts: set[str] | None = None,
    allow_dir: bool = False,
) -> Path:
    """Validates a user-supplied output path is safely rooted inside exports_dir (blocks UNC, ADS, DOS devices & traversal)."""
    s = str(raw_path or "").strip()
    if not s:
        raise ValueError("Output path must not be empty")
    norm_s = s.replace("/", "\\")
    if "\x00" in s or norm_s.startswith("\\\\"):
        raise ValueError(f"UNC/device/NUL path is not allowed: {raw_path!r}")
    colon_start = 2 if (len(norm_s) >= 3 and norm_s[0].isalpha() and norm_s[1] == ":" and norm_s[2] == "\\") else 0
    if ":" in norm_s[colon_start:]:
        raise ValueError(f"NTFS Alternate Data Stream (':') is not allowed: {raw_path!r}")
    bad_dev = _has_windows_reserved_device_component(s)
    if bad_dev is not None:
        raise ValueError(f"Windows reserved device name '{bad_dev}' is not allowed in output path: {raw_path!r}")
    root = exports_dir.resolve()
    cand = Path(s)
    if not cand.is_absolute():
        cand = root / cand
    resolved = cand.resolve()
    bad_resolved_dev = _has_windows_reserved_device_component(str(resolved))
    if bad_resolved_dev is not None:
        raise ValueError(f"Windows reserved device name '{bad_resolved_dev}' is not allowed in resolved path: {raw_path!r}")
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise ValueError(f"Output path must stay inside exports directory ({root}); got {raw_path!r}") from exc
    if allowed_exts and not allow_dir:
        if resolved.suffix.lower() not in allowed_exts:
            raise ValueError(f"Output path must end with one of {sorted(allowed_exts)}; got {raw_path!r}")
    return resolved


def _validate_batch_output_args(extras: list[str], exports_dir: Path, *, cmd_lower: str = "") -> str | None:
    """Validates output file/dir arguments passed after -out/-file/-dir/-trace/-log (and positional -setLogPath) stay inside exports_dir, rewriting relative paths in place."""
    if cmd_lower == "-setlogpath":
        if not extras or not str(extras[0] or "").strip() or str(extras[0]).strip().startswith("-"):
            return "Missing output directory path for '-setLogPath'"
        try:
            extras[0] = str(_resolve_safe_export_path(str(extras[0]), exports_dir, allow_dir=True))
        except ValueError as ve:
            return f"Unsafe output path for '-setLogPath': {ve}"
    out_flags = {"-out", "-file", "-dir", "-trace", "-log"}
    i = 0
    while i < len(extras):
        tok = str(extras[i] or "").strip()
        if tok.lower() in out_flags:
            if i + 1 >= len(extras):
                return f"Missing output path after '{tok}'"
            val = str(extras[i + 1] or "").strip()
            if not val or val.startswith("-"):
                return f"Missing or invalid output path after '{tok}': {val!r}"
            try:
                resolved = _resolve_safe_export_path(val, exports_dir, allow_dir=True)
            except ValueError as ve:
                return f"Unsafe output path for '{tok}': {ve}"
            # Always rewrite to the resolved absolute path inside exports_dir so E-Sys.bat (cwd=esys_home) cannot write relative files into E-Sys install dir!
            extras[i + 1] = str(resolved)
            i += 2
            continue
        i += 1
    return None

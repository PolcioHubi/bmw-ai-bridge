from __future__ import annotations

import gzip
import re
import threading
import time
import xml.etree.ElementTree as ET
import zlib
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from ..cafd_norm import (
    extract_cafd_version_str,
    extract_canonical_patch_mask,
    normalize_did_aliases,
    parse_strict_int,
)
from ..file_io import (
    atomic_write_text,
    cross_process_file_lock as _cross_process_file_lock,
)
from .dtc_index import OfflineDtcIndex
from .enrichment import (
    enrich_caf_payload as _enrich_caf_payload,
    enrich_diff_result as _enrich_diff_result,
    enrich_fa_decode as _enrich_fa_decode,
    resolve_symbolic_patches as _resolve_symbolic_patches,
)
from .fa_options import FaOptionsValidator, _norm_opt_code
from .fp_decoder import FpCriteriaDecoder
from .models import _MY_NAMES_HEADER, _RULE_SA_RE, NameHit
from .table import _CafdTable
from .versions import (
    _is_unverified_comment,
    _parse_strict_bool,
    _parse_strict_int,
    _sanitize_tsv_cell,
    build_layout_hashes,
    extract_cafd_id,
    extract_cafd_version,
    is_trimmed_name,
    is_trimmed_option_name,
    norm_did_addr,
    norm_mask_bin,
    norm_value_hex,
    normalize_did,
    validate_versions_spec,
    version_matches_spec,
    version_spec_is_exact_single,
    version_spec_is_subset,
    version_spec_span_size,
    version_specs_overlap,
)


class OpenCafdMapStore:
    """Thread-safe, lazy-loading read/write store for OpenCAFDMap untrimmed CAFD name maps and offline SA/FA tables.

    Data layout under `root_dir` (default: `data/opencafdmap`):
      - `names/my_names.tsv`                     (local / AI-discovered overlay, upstream TSV format)
      - `names/versioned/*.tsv`                  (version-scoped community TSVs with 9th `versions` column)
      - `names/*.tsv`                            (manually verified community TSVs, verified=True)
      - `untrimmed/bmw/<CAFD_ID>.tsv.gz`         (BMW official untrimmed names, verified=True)
      - `definitions/**/*.xml`                   (contributed <CafdDefinition> XMLs)
      - `untrimmed/transferred/<CAFD_ID>.tsv.gz` (realigned E-Sys Plus names, verified=False)
      - `names/cheatsheet/fdl_names.tsv`         (curated cheat-sheet FDL names)
      - `<cheatsheets_dir>/*.xml`                (optional live E-Sys XML cheat-sheet fallback, verified=False)
      - `data/sa_titles.tsv`                     (SA code -> English title)
      - `data/ecu_cafd.tsv`, `data/ecu_extra.tsv` (CAFD ID -> ECU names)
      - `data/fa/codes.tsv.gz`, `series.tsv.gz`, `typekeys.tsv.gz` (FA/VO offline lookup tables)
    """

    def __init__(self, root_dir: Path, cheatsheets_dir: Path | None = None) -> None:
        self.root_dir = Path(root_dir)
        self.cheatsheets_dir = Path(cheatsheets_dir) if cheatsheets_dir is not None else None
        self._lock = threading.RLock()
        self._reload_gen = 0
        self._my_names_sig: tuple[int, int] | None = self._stat_my_names()
        self._cafd_cache: dict[str, _CafdTable] = {}
        self._community_indexed = False
        self._comm_by_cafd: dict[str, list[tuple[str, bool, list[str], str]]] = {}
        self._xml_indexed = False
        self._xml_by_cafd: dict[str, list[Path]] = {}
        self._cs_xml_indexed = False
        self._cs_xml_by_cafd: dict[str, list[tuple[str, int, int, str, str, str, str, str, str, str, bool]]] = {}
        self._meta_loaded = False
        self._sa_codes: dict[str, dict[str, str]] = {}
        self._ecu_by_cafd: dict[str, list[str]] = {}
        self._series_codes: dict[str, dict[str, set[str]]] = {}
        self._typekeys: dict[str, dict[str, str]] = {}
        data_dir = self.root_dir / "data"
        self._dtc_index = OfflineDtcIndex(data_dir)
        self._fa_options = FaOptionsValidator(data_dir)
        self._fp_decoder = FpCriteriaDecoder(data_dir)

    @property
    def available(self) -> bool:
        return self.root_dir.exists() and self.root_dir.is_dir()

    @property
    def dtc_index_available(self) -> bool:
        return self.available and self._dtc_index.available

    @property
    def my_names_path(self) -> Path:
        return self.root_dir / "names" / "my_names.tsv"

    def _stat_my_names(self) -> tuple[int, int] | None:
        try:
            st = self.my_names_path.stat()
            return (int(st.st_mtime_ns), int(st.st_size))
        except OSError:
            return None

    def reload(self, caf_id: str = "") -> None:
        """Invalidates cached name tables, XML definitions, and SA/FA metadata so disk edits take effect immediately (#326)."""
        cid = extract_cafd_id(caf_id) if caf_id else ""
        with self._lock:
            self._reload_gen += 1
            new_sig = self._stat_my_names()
            sig_changed = new_sig != self._my_names_sig
            self._my_names_sig = new_sig
            self._community_indexed = False
            self._comm_by_cafd.clear()
            self._cs_xml_indexed = False
            self._cs_xml_by_cafd.clear()
            if hasattr(self, "_xml_indexed"):
                self._xml_indexed = False
            if hasattr(self, "_xml_by_cafd"):
                self._xml_by_cafd.clear()
            self._meta_loaded = False
            self._sa_codes.clear()
            self._ecu_by_cafd.clear()
            self._series_codes.clear()
            self._typekeys.clear()
            self._dtc_index.reload()
            self._fa_options.reload()
            self._fp_decoder.reload()
            if cid and not sig_changed:
                self._cafd_cache.pop(cid, None)
            else:
                self._cafd_cache.clear()

    # ------------------------------------------------------------------
    # Offline SA / FA / ECU metadata
    # ------------------------------------------------------------------
    def _ensure_meta(self) -> None:
        if self._meta_loaded:
            return
        with self._lock:
            if self._meta_loaded:
                return
            data_dir = self.root_dir / "data"
            if data_dir.is_dir():
                # 1. data/sa_titles.tsv
                sa_tsv = data_dir / "sa_titles.tsv"
                if sa_tsv.is_file():
                    try:
                        for line in sa_tsv.read_text(encoding="utf-8", errors="replace").splitlines():
                            if not line or line.startswith("#"):
                                continue
                            parts = line.split("\t")
                            if len(parts) >= 2 and parts[0].strip().lower() != "code":
                                code = parts[0].strip().upper()
                                title = parts[1].strip()
                                if code and title:
                                    self._sa_codes[code] = {"code": code, "kind": "SA", "title": title}
                    except OSError:
                        pass

                # 2. data/fa/codes.tsv.gz (richer kind/classes metadata; fills missing & enriches kind/classes)
                codes_gz = data_dir / "fa" / "codes.tsv.gz"
                if codes_gz.is_file():
                    try:
                        with gzip.open(codes_gz, "rt", encoding="utf-8", errors="replace") as f:
                            for line in f:
                                line = line.rstrip("\r\n")
                                if not line or line.startswith("#"):
                                    continue
                                parts = line.split("\t")
                                if len(parts) >= 3 and parts[0].strip().lower() != "code":
                                    code = parts[0].strip().upper()
                                    kind = parts[1].strip().upper() or "SA"
                                    title = parts[2].strip()
                                    classes = parts[3].strip() if len(parts) >= 4 else ""
                                    if code and title:
                                        existing = self._sa_codes.get(code)
                                        if existing is None:
                                            entry = {"code": code, "kind": kind, "title": title}
                                            if classes:
                                                entry["classes"] = classes
                                            self._sa_codes[code] = entry
                                        else:
                                            if kind and existing.get("kind") != kind:
                                                existing["kind"] = kind
                                            if classes and "classes" not in existing:
                                                existing["classes"] = classes
                    except (OSError, EOFError, gzip.BadGzipFile, zlib.error):
                        pass

                # 3. data/ecu_cafd.tsv & data/ecu_extra.tsv
                for ecu_file in (data_dir / "ecu_cafd.tsv", data_dir / "ecu_extra.tsv"):
                    if not ecu_file.is_file():
                        continue
                    try:
                        for line in ecu_file.read_text(encoding="utf-8", errors="replace").splitlines():
                            if not line or line.startswith("#"):
                                continue
                            parts = line.split("\t")
                            if len(parts) >= 2:
                                ecu_nm = parts[0].strip()
                                cid = extract_cafd_id(parts[1].strip())
                                if ecu_nm and cid:
                                    lst = self._ecu_by_cafd.setdefault(cid, [])
                                    if ecu_nm not in lst:
                                        lst.append(ecu_nm)
                    except OSError:
                        pass

                # 4. data/fa/series.tsv.gz
                series_gz = data_dir / "fa" / "series.tsv.gz"
                if series_gz.is_file():
                    try:
                        with gzip.open(series_gz, "rt", encoding="utf-8", errors="replace") as f:
                            for line in f:
                                line = line.rstrip("\r\n")
                                if not line or line.startswith("#"):
                                    continue
                                parts = line.split("\t")
                                if len(parts) >= 3 and parts[0].strip().lower() != "series":
                                    ser = parts[0].strip().upper()
                                    kind = parts[1].strip().upper()
                                    codes = {c.strip().upper() for c in parts[2].split() if c.strip()}
                                    if ser and kind and codes:
                                        self._series_codes.setdefault(ser, {}).setdefault(kind, set()).update(codes)
                    except (OSError, EOFError, gzip.BadGzipFile, zlib.error):
                        pass

                # 5. data/fa/typekeys.tsv.gz
                tk_gz = data_dir / "fa" / "typekeys.tsv.gz"
                if tk_gz.is_file():
                    try:
                        with gzip.open(tk_gz, "rt", encoding="utf-8", errors="replace") as f:
                            header: list[str] = []
                            for line in f:
                                line = line.rstrip("\r\n")
                                if not line or line.startswith("#"):
                                    continue
                                parts = line.split("\t")
                                if not header and parts[0].strip().lower() == "typekey":
                                    header = [p.strip() for p in parts]
                                    continue
                                if header and parts and parts[0].strip():
                                    tk = parts[0].strip().upper()
                                    row: dict[str, str] = {}
                                    for idx, col in enumerate(header):
                                        if idx < len(parts) and parts[idx].strip():
                                            row[col] = parts[idx].strip()
                                    if row:
                                        self._typekeys[tk] = row
                    except (OSError, EOFError, gzip.BadGzipFile, zlib.error):
                        pass

            self._meta_loaded = True

    def lookup_sa(self, code: str) -> dict[str, str] | None:
        c = (code or "").strip().upper().lstrip("$+-")
        if not c:
            return None
        norm = _norm_opt_code(c)
        with self._lock:
            self._ensure_meta()
            if c in self._sa_codes:
                return dict(self._sa_codes[c])
            if norm and norm in self._sa_codes:
                return dict(self._sa_codes[norm])
            return None

    def lookup_typekey(self, typekey: str) -> dict[str, str] | None:
        tk = (typekey or "").strip().upper()
        with self._lock:
            self._ensure_meta()
            row = self._typekeys.get(tk)
            return dict(row) if row else None

    def lookup_ecu_for_cafd(self, caf_id: str) -> list[str]:
        cid = extract_cafd_id(caf_id)
        with self._lock:
            self._ensure_meta()
            return list(self._ecu_by_cafd.get(cid, []))

    def _resolve_series_table_key_locked(self, series: str) -> str:
        """Resolves a BMW chassis or main_series code (e.g. 'F48', 'F048', 'G20') to its key in `_series_codes`."""
        ser = (series or "").strip().upper()
        if not ser:
            return ""
        if ser in self._series_codes:
            return ser
        # Try zero-padded 4-char chassis/main_series form (e.g. G20 -> G020, F30 -> F030)
        if len(ser) == 3 and ser[0].isalpha() and ser[1:].isdigit():
            padded = f"{ser[0]}0{ser[1:]}"
            if padded in self._series_codes:
                return padded
        try:
            from ..presets import resolve_bmw_platform

            plat = resolve_bmw_platform(ser, prefer_chassis=True)
            ms = str(plat.get("mainseries") or "").strip().upper()
            if ms and ms in self._series_codes:
                return ms
            ch = str(plat.get("series") or plat.get("chassis") or "").strip().upper()
            if ch and ch in self._series_codes:
                return ch
        except Exception:
            pass
        return ""

    def check_code_for_series(self, series: str, code: str, kind: str = "SA") -> bool | None:
        """Checks whether `code` is listed for `series` (`SA`, `E`, `HO`, `TK`). Returns None if series unknown."""
        with self._lock:
            self._ensure_meta()
            ser = self._resolve_series_table_key_locked(series)
            if not ser:
                return None
            k = (kind or "SA").strip().upper()
            bucket = self._series_codes[ser].get(k)
            if not bucket:
                return None
            c = (code or "").strip().upper().lstrip("$+-")
            if k == "SA":
                c = _norm_opt_code(c)
            return c in bucket

    def annotate_rule_sa_titles(self, series_rules: dict[str, Any] | str) -> dict[str, str]:
        """Extracts referenced SA codes from CAFD `series_rules` and maps them to offline English titles."""
        text = " ".join(str(v) for v in series_rules.values()) if isinstance(series_rules, dict) else str(series_rules or "")
        if not text:
            return {}
        found: dict[str, str] = {}
        with self._lock:
            self._ensure_meta()
            for m in _RULE_SA_RE.finditer(text):
                code = m.group(1).upper()
                if code not in found:
                    info = self._sa_codes.get(code)
                    if info and info.get("title"):
                        found[f"SA{code}"] = info["title"]
        return found

    # ------------------------------------------------------------------
    # Per-CAFD table indexing & loading
    # ------------------------------------------------------------------
    def _ensure_community_index(self) -> None:
        if self._community_indexed:
            return
        with self._lock:
            if self._community_indexed:
                return
            names_dir = self.root_dir / "names"
            if names_dir.is_dir():
                for tsv_path in sorted(names_dir.rglob("*.tsv")):
                    rel_parts = tsv_path.relative_to(names_dir).parts
                    fname_low = tsv_path.name.lower()
                    if len(rel_parts) == 1 and fname_low == "my_names.tsv":
                        bucket_kind = "my_names"
                        default_verified = True
                    elif len(rel_parts) >= 2 and rel_parts[0].lower() == "versioned":
                        bucket_kind = "community_versioned"
                        default_verified = True
                    elif len(rel_parts) >= 2 and rel_parts[0].lower() == "cheatsheet":
                        bucket_kind = "cheatsheet_tsv"
                        default_verified = True
                    elif fname_low.startswith("legacy_"):
                        bucket_kind = "legacy_tsv"
                        default_verified = False
                    else:
                        bucket_kind = "community_tsv"
                        default_verified = True
                    try:
                        tsv_text = tsv_path.read_text(encoding="utf-8", errors="replace")
                        for line in re.split(r"\r\n|\n|\r", tsv_text):
                            if not line or line.startswith("#"):
                                continue
                            cols = line.split("\t")
                            if len(cols) < 7:
                                continue
                            cid = extract_cafd_id(cols[0])
                            if not cid:
                                continue
                            comment = cols[7].strip() if len(cols) >= 8 else ""
                            versions = cols[8].strip() if len(cols) >= 9 else ""
                            row_verified = default_verified and (not _is_unverified_comment(comment))
                            self._comm_by_cafd.setdefault(cid, []).append((bucket_kind, row_verified, cols, versions))
                    except OSError:
                        pass
            self._community_indexed = True

    def _ensure_cheatsheet_xml_index(self) -> None:
        if self._cs_xml_indexed:
            return
        with self._lock:
            if self._cs_xml_indexed:
                return
            cs_dir = self.cheatsheets_dir
            if cs_dir is not None and cs_dir.is_dir():
                try:
                    from ..cheatsheets import parse_cheatsheet_xml
                except Exception:
                    parse_cheatsheet_xml = None  # type: ignore[assignment]
                if parse_cheatsheet_xml is not None:
                    for xml_p in sorted(cs_dir.glob("*.xml")):
                        try:
                            entries, _ = parse_cheatsheet_xml(xml_p)
                        except Exception:
                            continue
                        for entry in entries:
                            cid = extract_cafd_id(entry.cafd_id)
                            if not cid:
                                continue
                            desc = (entry.description or "").strip()
                            note = f"Cheatsheet ({entry.source_file}): {desc}" if desc else f"Cheatsheet ({entry.source_file})"
                            c_ver = (entry.cafd_version or "").strip()
                            c_src = (entry.source_file or "").strip()
                            c_inc = bool(entry.incomplete)
                            for p in entry.patches:
                                if not p.did_hex or p.start is None:
                                    continue
                                addr = norm_did_addr(p.did_hex)
                                st = int(p.start)
                                en = int(p.end if p.end is not None else p.start)
                                mk = norm_mask_bin(f"{p.mask_bin}b" if p.mask_bin else p.mask_int)
                                fn_nm = "" if is_trimmed_name(p.function_name) else p.function_name.strip()
                                vh = norm_value_hex(p.value_hex)
                                opt_nm = "" if is_trimmed_option_name(p.option_name) else p.option_name.strip()
                                if fn_nm or opt_nm or note:
                                    self._cs_xml_by_cafd.setdefault(cid, []).append(
                                        (addr, st, en, mk, fn_nm, vh, opt_nm, note, c_ver, c_src, c_inc)
                                    )
            self._cs_xml_indexed = True

    def _ensure_xml_index(self) -> None:
        if self._xml_indexed:
            return
        with self._lock:
            if self._xml_indexed:
                return
            defs_dir = self.root_dir / "definitions"
            if defs_dir.is_dir():
                for xml_p in sorted(defs_dir.rglob("*.xml")):
                    try:
                        root = ET.parse(xml_p).getroot()
                        if root.tag.split("}")[-1].lower() != "cafddefinition":
                            continue
                        cid = extract_cafd_id(root.get("cafdId", "") or xml_p.stem)
                        if cid:
                            self._xml_by_cafd.setdefault(cid, []).append(xml_p)
                    except (ET.ParseError, OSError, UnicodeError, LookupError):
                        continue
            self._xml_indexed = True

    def _untrimmed_pack_path(self, bucket: str, cid: str) -> Path:
        """Resolves an untrimmed `.tsv.gz` pack, supporting both `untrimmed/<bucket>/` and upstream `definitions/untrimmed/<bucket>/`."""
        direct = self.root_dir / "untrimmed" / bucket / f"{cid}.tsv.gz"
        if direct.is_file():
            return direct
        nested = self.root_dir / "definitions" / "untrimmed" / bucket / f"{cid}.tsv.gz"
        if nested.is_file():
            return nested
        return direct

    def _count_untrimmed_packs(self, bucket: str) -> int:
        stems: set[str] = set()
        for d in (
            self.root_dir / "untrimmed" / bucket,
            self.root_dir / "definitions" / "untrimmed" / bucket,
        ):
            if d.is_dir():
                for p in d.glob("*.tsv.gz"):
                    stems.add(p.name.upper())
        return len(stems)

    def _load_tsv_gz_pack(
        self,
        gz_path: Path,
        target_groups: dict[Any, Any],
        target_funcs: dict[Any, Any],
        target_vals: dict[Any, Any],
        collect_field_index: bool = False,
    ) -> tuple[dict[tuple[str, int, int, str], str], dict[tuple[str, int, int, str, str], str]]:
        field_fn_sets: dict[tuple[str, int, int, str], set[str]] = {}
        field_val_sets: dict[tuple[str, int, int, str, str], set[str]] = {}
        if not gz_path.is_file():
            return {}, {}
        try:
            with gzip.open(gz_path, "rt", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.rstrip("\r\n")
                    if not line or line.startswith("#"):
                        continue
                    cols = line.split("\t")
                    if len(cols) < 8:
                        continue
                    kind = cols[0].strip().upper()
                    addr = norm_did_addr(cols[1])
                    lhash = cols[2].strip().lower()
                    name = cols[7].strip()
                    if not addr or not name or name == "?":
                        continue  # upstream: '?' means this entry exists, but no source names it
                    if kind == "G":
                        target_groups.setdefault((addr, lhash or "*"), name)
                    elif kind == "F":
                        try:
                            st, en = int(cols[3]), int(cols[4])
                        except ValueError:
                            continue
                        mk = norm_mask_bin(cols[5])
                        if lhash:
                            target_funcs.setdefault((addr, lhash, st, en, mk), name)
                        if collect_field_index:
                            field_fn_sets.setdefault((addr, st, en, mk), set()).add(name)
                    elif kind == "V":
                        try:
                            st, en = int(cols[3]), int(cols[4])
                        except ValueError:
                            continue
                        mk = norm_mask_bin(cols[5])
                        vh = norm_value_hex(cols[6])
                        if not vh:
                            continue
                        if lhash:
                            target_vals.setdefault((addr, lhash, st, en, mk, vh), name)
                        if collect_field_index:
                            field_val_sets.setdefault((addr, st, en, mk, vh), set()).add(name)
        except (OSError, EOFError, gzip.BadGzipFile, zlib.error):
            pass

        unamb_fns = {k: next(iter(v)) for k, v in field_fn_sets.items() if len(v) == 1}
        unamb_vals = {k: next(iter(v)) for k, v in field_val_sets.items() if len(v) == 1}
        return unamb_fns, unamb_vals

    def get_table(self, caf_id: str) -> _CafdTable | None:
        cid = extract_cafd_id(caf_id)
        if not cid or not self.available:
            return None
        with self._lock:
            cur_sig = self._stat_my_names()
            if cur_sig != self._my_names_sig:
                # External process/instance modified or deleted my_names.tsv (#154)
                self._my_names_sig = cur_sig
                self._reload_gen += 1
                self._community_indexed = False
                self._comm_by_cafd.clear()
                self._cafd_cache.clear()
            cached = self._cafd_cache.get(cid)
            if cached is not None:
                return cached if cached.has_any() else None
            # Hold self._lock across index ensuring AND snapshot capture so concurrent reload() cannot empty rows under the new gen_snap
            self._ensure_community_index()
            self._ensure_xml_index()
            self._ensure_cheatsheet_xml_index()
            gen_snap = self._reload_gen
            comm_rows = list(self._comm_by_cafd.get(cid, []))
            xml_paths = list(self._xml_by_cafd.get(cid, []))
            cs_xml_rows = list(self._cs_xml_by_cafd.get(cid, []))

        tbl = _CafdTable(cafd_id=cid)

        def _store_tsv_hit(
            bucket_kind: str,
            verified: bool,
            versions: str,
            key: Any,
            hit: NameHit,
            *,
            my_ver_v: list[tuple[Any, str, NameHit]],
            my_ver_u: list[tuple[Any, str, NameHit]],
            my_v: dict[Any, NameHit],
            my_u: dict[Any, NameHit],
            ver_comm: list[tuple[Any, str, NameHit]],
            ver_comm_u: list[tuple[Any, str, NameHit]],
            comm: dict[Any, NameHit],
            comm_u: dict[Any, NameHit],
            legacy: dict[Any, NameHit],
            cs: dict[Any, NameHit] | None = None,
            strict_legacy: bool = False,
        ) -> None:
            if bucket_kind == "my_names":
                if versions:
                    (my_ver_v if verified else my_ver_u).append((key, versions, hit))
                else:
                    (my_v if verified else my_u).setdefault(key, hit)
            elif bucket_kind == "community_versioned" and versions:
                (ver_comm if verified else ver_comm_u).append((key, versions, hit))
            elif bucket_kind in ("community_tsv", "community_versioned"):
                (comm if verified else comm_u).setdefault(key, hit)
            elif cs is not None and bucket_kind == "cheatsheet_tsv":
                cs.setdefault(key, hit)
            elif not strict_legacy or bucket_kind == "legacy_tsv":
                legacy.setdefault(key, hit)

        # 1. Local my_names.tsv / versioned / community / cheatsheet / legacy TSV rows
        # Pre-pass: collect unverified parent function coordinates per logical bucket so child value rows
        # with overlapping version specs or split across names/*.tsv and names/versioned/*.tsv inherit verified=False.
        def _logical_bucket(bk: str) -> str:
            return "community" if bk in ("community_tsv", "community_versioned") else bk

        unverified_fn_vers: dict[tuple[str, str, int, int, str], list[str]] = {}
        for bucket_kind, verified, cols, versions in comm_rows:
            if verified:
                continue
            addr = norm_did_addr(cols[1])
            st_s = cols[2].strip()
            en_s = cols[3].strip()
            mk_s = cols[4].strip()
            vh_s = norm_value_hex(cols[5])
            if not addr or vh_s or not st_s:
                continue
            try:
                st = int(st_s)
                en = int(en_s) if en_s else st
            except ValueError:
                continue
            mk = norm_mask_bin(mk_s)
            unverified_fn_vers.setdefault((_logical_bucket(bucket_kind), addr, st, en, mk), []).append(versions)

        for bucket_kind, verified, cols, versions in comm_rows:
            addr = norm_did_addr(cols[1])
            st_s = cols[2].strip()
            en_s = cols[3].strip()
            mk_s = cols[4].strip()
            vh_s = norm_value_hex(cols[5])
            name = cols[6].strip()
            comment = cols[7].strip() if len(cols) >= 8 else ""
            val_vers = cols[9].strip() if (bucket_kind == "my_names" and len(cols) >= 10) else ""
            if not addr:
                continue
            eff_verified = verified
            if not st_s and not en_s and not mk_s and not vh_s:
                if name:
                    if bucket_kind == "my_names" and eff_verified and val_vers:
                        _store_tsv_hit(
                            bucket_kind, True, val_vers, addr, NameHit(name, "local_verified", True, comment),
                            my_ver_v=tbl.my_ver_v_groups, my_ver_u=tbl.my_ver_u_groups,
                            my_v=tbl.my_v_groups, my_u=tbl.my_u_groups,
                            ver_comm=tbl.ver_comm_groups, ver_comm_u=tbl.ver_comm_u_groups,
                            comm=tbl.comm_groups, comm_u=tbl.comm_u_groups,
                            legacy=tbl.legacy_groups, strict_legacy=True,
                        )
                        _store_tsv_hit(
                            bucket_kind, False, versions, addr, NameHit(name, "local_re_hypothesis", False, comment),
                            my_ver_v=tbl.my_ver_v_groups, my_ver_u=tbl.my_ver_u_groups,
                            my_v=tbl.my_v_groups, my_u=tbl.my_u_groups,
                            ver_comm=tbl.ver_comm_groups, ver_comm_u=tbl.ver_comm_u_groups,
                            comm=tbl.comm_groups, comm_u=tbl.comm_u_groups,
                            legacy=tbl.legacy_groups, strict_legacy=True,
                        )
                    else:
                        src_label = (
                            ("local_verified" if eff_verified else "local_re_hypothesis")
                            if bucket_kind == "my_names"
                            else bucket_kind
                        )
                        _store_tsv_hit(
                            bucket_kind, eff_verified, versions, addr, NameHit(name, src_label, eff_verified, comment),
                            my_ver_v=tbl.my_ver_v_groups, my_ver_u=tbl.my_ver_u_groups,
                            my_v=tbl.my_v_groups, my_u=tbl.my_u_groups,
                            ver_comm=tbl.ver_comm_groups, ver_comm_u=tbl.ver_comm_u_groups,
                            comm=tbl.comm_groups, comm_u=tbl.comm_u_groups,
                            legacy=tbl.legacy_groups, strict_legacy=True,
                        )
                continue
            try:
                st = int(st_s)
                en = int(en_s) if en_s else st
            except ValueError:
                continue
            mk = norm_mask_bin(mk_s)
            if vh_s and eff_verified:
                parent_vers = unverified_fn_vers.get((_logical_bucket(bucket_kind), addr, st, en, mk))
                if parent_vers and any(version_specs_overlap(pv, versions) for pv in parent_vers):
                    eff_verified = False
            src_label = (
                ("local_verified" if eff_verified else "local_re_hypothesis")
                if bucket_kind == "my_names"
                else bucket_kind
            )
            if not vh_s:
                fkey = (addr, st, en, mk)
                if comment:
                    if bucket_kind == "my_names":
                        if eff_verified and val_vers:
                            tbl.my_ver_comments.append((fkey, val_vers, comment, True))
                            if versions:
                                tbl.my_ver_comments.append((fkey, versions, comment, False))
                            else:
                                tbl.my_comments.setdefault(fkey, (comment, False))
                        elif versions:
                            tbl.my_ver_comments.append((fkey, versions, comment, eff_verified))
                        else:
                            tbl.my_comments.setdefault(fkey, (comment, eff_verified))
                    elif bucket_kind == "community_versioned" and versions:
                        tbl.ver_comm_comments.append((fkey, versions, comment))
                    elif bucket_kind in ("community_tsv", "community_versioned"):
                        tbl.comm_comments.setdefault(fkey, comment)
                if name:
                    if bucket_kind == "my_names" and eff_verified and val_vers:
                        _store_tsv_hit(
                            bucket_kind, True, val_vers, fkey, NameHit(name, "local_verified", True, comment),
                            my_ver_v=tbl.my_ver_v_funcs, my_ver_u=tbl.my_ver_u_funcs,
                            my_v=tbl.my_v_funcs, my_u=tbl.my_u_funcs,
                            ver_comm=tbl.ver_comm_funcs, ver_comm_u=tbl.ver_comm_u_funcs,
                            comm=tbl.comm_funcs, comm_u=tbl.comm_u_funcs,
                            legacy=tbl.legacy_funcs, cs=tbl.cs_funcs,
                        )
                        _store_tsv_hit(
                            bucket_kind, False, versions, fkey, NameHit(name, "local_re_hypothesis", False, comment),
                            my_ver_v=tbl.my_ver_v_funcs, my_ver_u=tbl.my_ver_u_funcs,
                            my_v=tbl.my_v_funcs, my_u=tbl.my_u_funcs,
                            ver_comm=tbl.ver_comm_funcs, ver_comm_u=tbl.ver_comm_u_funcs,
                            comm=tbl.comm_funcs, comm_u=tbl.comm_u_funcs,
                            legacy=tbl.legacy_funcs, cs=tbl.cs_funcs,
                        )
                    else:
                        _store_tsv_hit(
                            bucket_kind, eff_verified, versions, fkey, NameHit(name, src_label, eff_verified, comment),
                            my_ver_v=tbl.my_ver_v_funcs, my_ver_u=tbl.my_ver_u_funcs,
                            my_v=tbl.my_v_funcs, my_u=tbl.my_u_funcs,
                            ver_comm=tbl.ver_comm_funcs, ver_comm_u=tbl.ver_comm_u_funcs,
                            comm=tbl.comm_funcs, comm_u=tbl.comm_u_funcs,
                            legacy=tbl.legacy_funcs, cs=tbl.cs_funcs,
                        )
            elif name:
                vkey = (addr, st, en, mk, vh_s)
                if bucket_kind == "my_names" and eff_verified and val_vers:
                    _store_tsv_hit(
                        bucket_kind, True, val_vers, vkey, NameHit(name, "local_verified", True, comment),
                        my_ver_v=tbl.my_ver_v_vals, my_ver_u=tbl.my_ver_u_vals,
                        my_v=tbl.my_v_vals, my_u=tbl.my_u_vals,
                        ver_comm=tbl.ver_comm_vals, ver_comm_u=tbl.ver_comm_u_vals,
                        comm=tbl.comm_vals, comm_u=tbl.comm_u_vals,
                        legacy=tbl.legacy_vals, cs=tbl.cs_vals,
                    )
                    _store_tsv_hit(
                        bucket_kind, False, versions, vkey, NameHit(name, "local_re_hypothesis", False, comment),
                        my_ver_v=tbl.my_ver_v_vals, my_ver_u=tbl.my_ver_u_vals,
                        my_v=tbl.my_v_vals, my_u=tbl.my_u_vals,
                        ver_comm=tbl.ver_comm_vals, ver_comm_u=tbl.ver_comm_u_vals,
                        comm=tbl.comm_vals, comm_u=tbl.comm_u_vals,
                        legacy=tbl.legacy_vals, cs=tbl.cs_vals,
                    )
                else:
                    _store_tsv_hit(
                        bucket_kind, eff_verified, versions, vkey, NameHit(name, src_label, eff_verified, comment),
                        my_ver_v=tbl.my_ver_v_vals, my_ver_u=tbl.my_ver_u_vals,
                        my_v=tbl.my_v_vals, my_u=tbl.my_u_vals,
                        ver_comm=tbl.ver_comm_vals, ver_comm_u=tbl.ver_comm_u_vals,
                        comm=tbl.comm_vals, comm_u=tbl.comm_u_vals,
                        legacy=tbl.legacy_vals, cs=tbl.cs_vals,
                    )

        # 2. BMW official untrimmed TSV.GZ
        bmw_gz = self._untrimmed_pack_path("bmw", cid)
        unamb_fns, unamb_vals = self._load_tsv_gz_pack(
            bmw_gz, tbl.bmw_groups, tbl.bmw_funcs, tbl.bmw_vals, collect_field_index=True
        )
        tbl.bmw_field_funcs = unamb_fns
        tbl.bmw_field_vals = unamb_vals

        # 3. Contributed <CafdDefinition> XMLs
        for xml_p in xml_paths:
            try:
                root = ET.parse(xml_p).getroot()
                for grp in root.iter():
                    if grp.tag.split("}")[-1].lower() != "group":
                        continue
                    addr = norm_did_addr(grp.get("id", ""))
                    gname = (grp.get("name", "") or "").strip()
                    if addr and gname and not is_trimmed_name(gname):
                        tbl.xml_groups.setdefault(addr, NameHit(gname, "contributed_xml", True))
                    for fn_el in grp:
                        if fn_el.tag.split("}")[-1].lower() != "function":
                            continue
                        try:
                            st = int(fn_el.get("start", ""))
                            en = int(fn_el.get("end", str(st)))
                        except ValueError:
                            continue
                        mk = norm_mask_bin(fn_el.get("mask", "11111111b"))
                        fname = (fn_el.get("name", "") or "").strip()
                        fcomm = (fn_el.get("comment", "") or "").strip()
                        if addr and fname and not is_trimmed_name(fname):
                            tbl.xml_funcs.setdefault((addr, st, en, mk), NameHit(fname, "contributed_xml", True, fcomm))
                        for val_el in fn_el:
                            if val_el.tag.split("}")[-1].lower() != "value":
                                continue
                            vh = norm_value_hex(val_el.get("code", ""))
                            lbl = (val_el.get("label", "") or "").strip()
                            if addr and vh and lbl and not is_trimmed_option_name(lbl):
                                tbl.xml_vals.setdefault((addr, st, en, mk, vh), NameHit(lbl, "contributed_xml", True))
            except (ET.ParseError, OSError, UnicodeError, LookupError):
                continue

        # 4. Transferred (realigned E-Sys Plus) TSV.GZ — strictly exact layout_hash, NEVER field-match!
        tr_gz = self._untrimmed_pack_path("transferred", cid)
        self._load_tsv_gz_pack(tr_gz, tbl.tr_groups, tbl.tr_funcs, tbl.tr_vals, collect_field_index=False)

        # 5. Live E-Sys XML cheat-sheet fallback (`data/cheatsheets/*.xml`, verified=False, version & completeness aware)
        for addr, st, en, mk, fn_nm, vh, opt_nm, note, c_ver, c_src, c_inc in cs_xml_rows:
            fkey = (addr, st, en, mk)
            if note:
                tbl.cs_xml_comments.append((fkey, c_ver, note, c_src, c_inc))
            if fn_nm:
                tbl.cs_xml_funcs.append((fkey, c_ver, NameHit(fn_nm, "cheatsheet_xml", False, note), c_src, c_inc))
            if vh and opt_nm:
                tbl.cs_xml_vals.append(((addr, st, en, mk, vh), c_ver, NameHit(opt_nm, "cheatsheet_xml", False, note), c_src, c_inc))

        with self._lock:
            if self._reload_gen == gen_snap:
                self._cafd_cache[cid] = tbl
        return tbl if tbl.has_any() else None

    # ------------------------------------------------------------------
    # Writable local/AI-discovered OpenCAFDMap overlay (`names/my_names.tsv`)
    # ------------------------------------------------------------------
    @staticmethod
    def _row_key(row: dict[str, Any]) -> tuple[str, str, int | None, int | None, str, str, str]:
        return (
            row["cafd_id"],
            row["address"],
            row["start"],
            row["end"],
            row["mask"],
            row["value_hex"],
            row.get("versions", ""),
        )

    @classmethod
    def _format_entry_key(cls, row_or_key: dict[str, Any] | tuple[str, str, int | None, int | None, str, str, str]) -> str:
        if isinstance(row_or_key, dict):
            cid, addr, st, en, mk, vh, ver = cls._row_key(row_or_key)
        else:
            cid, addr, st, en, mk, vh, ver = row_or_key
        st_s = "" if st is None else str(int(st))
        en_s = "" if en is None else str(int(en))
        return f"{cid}|{addr}|{st_s}|{en_s}|{mk}|{vh}|{ver}"

    @staticmethod
    def _parse_entry_key(
        raw_key: str,
        *,
        expected_cid: str = "",
        idx_e: int = 0,
    ) -> tuple[str, str, int | None, int | None, str, str, str]:
        s = str(raw_key or "").strip()
        parts = s.split("|")
        if len(parts) != 7:
            raise ValueError(
                f"Entry #{idx_e}: invalid entry_key {raw_key!r}; expected 7 pipe-separated fields "
                "'cafd_id|address|start|end|mask|value_hex|versions'."
            )
        k_cid = extract_cafd_id(parts[0])
        if not k_cid:
            raise ValueError(f"Entry #{idx_e}: invalid cafd_id in entry_key {raw_key!r}.")
        if expected_cid and k_cid != expected_cid:
            raise ValueError(
                f"Entry #{idx_e}: entry_key CAFD '{k_cid}' does not match requested caf_id '{expected_cid}'."
            )
        addr = normalize_did(parts[1], with_prefix=False, strict=True)
        if not addr:
            raise ValueError(f"Entry #{idx_e}: invalid DID address in entry_key {raw_key!r}.")
        st_s, en_s, mk_s, vh_s_raw, ver_s_raw = parts[2].strip(), parts[3].strip(), parts[4].strip(), parts[5].strip(), parts[6].strip()
        if not st_s:
            if en_s or mk_s or vh_s_raw:
                raise ValueError(f"Entry #{idx_e}: invalid group entry_key {raw_key!r} (end/mask/value_hex must be empty).")
            st_v, en_v, mk_v, vh_s = None, None, "", ""
        else:
            st_v = _parse_strict_int(st_s, "start", idx_e)
            en_v = st_v if not en_s else _parse_strict_int(en_s, "end", idx_e)
            if st_v < 0 or en_v < st_v:
                raise ValueError(f"Entry #{idx_e}: invalid byte range in entry_key {raw_key!r}.")
            if mk_s:
                bits, _iv = extract_canonical_patch_mask({"mask": mk_s}, context=f"Entry #{idx_e} entry_key")
                mk_v = f"{bits}b"
            else:
                mk_v = "11111111b"
            vh_s = norm_value_hex(vh_s_raw) if vh_s_raw else ""
            if vh_s_raw and not vh_s:
                raise ValueError(f"Entry #{idx_e}: invalid value_hex in entry_key {raw_key!r}.")
        ver_s = validate_versions_spec(ver_s_raw) if ver_s_raw else ""
        return (k_cid, addr, st_v, en_v, mk_v, vh_s, ver_s)

    @staticmethod
    def _parse_custom_entry_key(
        cid: str,
        raw: dict[str, Any],
        idx_e: int,
    ) -> tuple[str, int | None, int | None, str, str]:
        """Shared canonical coordinate/mask/value key parser for both save_custom_names and delete_custom_names (P1-36, P1-37)."""
        ctx = f"Entry #{idx_e}"
        addr = normalize_did_aliases(
            raw,
            keys=("did_hex", "address", "group", "did", "group_id", "storage_did"),
            with_prefix=False,
            allow_coding23=False,
            context=ctx,
        )
        if not addr or not re.fullmatch(r"[0-9A-F]{4,8}", addr):
            raise ValueError(f"{ctx}: valid hex did_hex/address (e.g. '0x3221', '3221', or int) is required.")

        raw_start = raw.get("start")
        raw_end = raw.get("end")
        raw_vh = raw.get("value_hex")
        has_raw_end = raw_end is not None and str(raw_end).strip() != ""
        has_any_mask = any(
            (mk_k in raw and raw[mk_k] is not None and (not isinstance(raw[mk_k], str) or raw[mk_k].strip() != ""))
            for mk_k in ("mask", "mask_bin", "mask_hex")
        )
        has_raw_vh = raw_vh is not None and (not isinstance(raw_vh, str) or raw_vh.strip() != "")

        if raw_start is None or (isinstance(raw_start, str) and raw_start.strip() == ""):
            if has_raw_end or has_any_mask or has_raw_vh:
                raise ValueError(f"{ctx}: end/mask/value_hex cannot be specified without start coordinate.")
            return addr, None, None, "", ""

        st_v = _parse_strict_int(raw_start, "start", idx_e)
        en_v = st_v if not has_raw_end else _parse_strict_int(raw_end, "end", idx_e)
        if st_v < 0 or en_v < st_v:
            raise ValueError(f"{ctx}: invalid byte range start={st_v}, end={en_v}.")

        bits, mask_iv = extract_canonical_patch_mask(raw, context=ctx)
        if mask_iv is None:
            mk_v = "11111111b"
        else:
            mk_v = f"{bits}b"

        vh_s = norm_value_hex(raw_vh) if has_raw_vh else ""
        if has_raw_vh and not vh_s:
            raise ValueError(f"{ctx}: invalid value_hex ({raw_vh!r}); expected valid hex bytes.")
        return addr, st_v, en_v, mk_v, vh_s

    def _read_my_names_with_meta(
        self,
        *,
        raise_on_error: bool = False,
        strict: bool = False,
    ) -> tuple[list[dict[str, Any]], list[str], bool]:
        """Reads `names/my_names.tsv` distinguishing confirmed FileNotFoundError from PermissionError/OSError (P1-39, P2-12).

        Returns `(rows, preserved_comments, file_exists)`.
        """
        path = self.my_names_path
        raw_bytes: bytes | None = None
        last_err: OSError | None = None
        for attempt in range(5):
            try:
                raw_bytes = path.read_bytes()
                last_err = None
                break
            except FileNotFoundError:
                return [], [], False
            except PermissionError as exc:
                last_err = exc
                if attempt < 4:
                    time.sleep(0.02 * (attempt + 1))
            except OSError as exc:
                last_err = exc
                break
        if last_err is not None:
            if raise_on_error or strict:
                raise last_err
            return [], [], True
        assert raw_bytes is not None

        if strict:
            try:
                raw_text = raw_bytes.decode("utf-8-sig")  # Excel and PowerShell 5.1 write a BOM
            except UnicodeDecodeError as exc:
                line_no = raw_bytes[: exc.start].count(b"\n") + 1
                raise ValueError(f"my_names.tsv line {line_no}: invalid UTF-8 byte sequence: {exc}") from exc
        else:
            raw_text = raw_bytes.decode("utf-8-sig", errors="replace")

        header_lines = {ln.rstrip("\r\n") for ln in _MY_NAMES_HEADER.splitlines()}
        preserved_comments: list[str] = []
        rows: list[dict[str, Any]] = []
        for line_no, line in enumerate(re.split(r"\r\n|\n|\r", raw_text), start=1):
            if not line:
                continue
            if line.startswith("#"):
                if line not in header_lines:
                    preserved_comments.append(line)
                continue
            cols = line.split("\t")
            if len(cols) < 7:
                if strict:
                    raise ValueError(
                        f"my_names.tsv line {line_no}: malformed row (expected >= 7 tab-separated columns, got {len(cols)})."
                    )
                continue
            cid = extract_cafd_id(cols[0])
            addr = normalize_did(cols[1], with_prefix=False, strict=True) if strict else norm_did_addr(cols[1])
            if not cid or not addr:
                if strict:
                    raise ValueError(
                        f"my_names.tsv line {line_no}: invalid cafd_id ({cols[0]!r}) or DID address ({cols[1]!r})."
                    )
                continue
            st_s = cols[2].strip()
            en_s = cols[3].strip()
            mk_s = cols[4].strip()
            vh_raw = cols[5].strip()
            vh_s = norm_value_hex(vh_raw) if vh_raw else ""
            if strict and vh_raw and not vh_s:
                raise ValueError(f"my_names.tsv line {line_no}: invalid value_hex ({vh_raw!r}).")
            name = cols[6].strip()
            comment = cols[7].strip() if len(cols) >= 8 else ""
            versions_raw = cols[8].strip() if len(cols) >= 9 else ""
            val_vers_raw = cols[9].strip() if len(cols) >= 10 else ""
            extra_cols = cols[10:] if len(cols) > 10 else []

            if versions_raw:
                try:
                    versions = validate_versions_spec(versions_raw)
                except ValueError as exc:
                    if strict:
                        raise ValueError(f"my_names.tsv line {line_no}: {exc}") from exc
                    versions = versions_raw
            else:
                versions = ""

            if val_vers_raw:
                try:
                    val_vers = validate_versions_spec(val_vers_raw)
                except ValueError as exc:
                    if strict:
                        raise ValueError(f"my_names.tsv line {line_no}: invalid validated_versions: {exc}") from exc
                    val_vers = val_vers_raw
            else:
                val_vers = ""

            if not st_s and not en_s and not mk_s and not vh_s:
                st_v, en_v, mk_v = None, None, ""
                kind = "group"
            else:
                try:
                    st_v = parse_strict_int(st_s, field_name="start", min_value=0) if strict else int(st_s)
                    en_v = (
                        st_v
                        if not en_s
                        else (parse_strict_int(en_s, field_name="end", min_value=st_v) if strict else int(en_s))
                    )
                except ValueError as exc:
                    if strict:
                        raise ValueError(
                            f"my_names.tsv line {line_no}: invalid start/end coordinates ({st_s!r}, {en_s!r}): {exc}"
                        ) from exc
                    continue
                if strict and mk_s:
                    mk_v = norm_mask_bin(mk_s, default="")
                    if not mk_v or not re.fullmatch(r"[01]+b", mk_v) or "1" not in mk_v:
                        raise ValueError(f"my_names.tsv line {line_no}: invalid bitmask ({mk_s!r}).")
                else:
                    mk_v = norm_mask_bin(mk_s)
                if vh_s:
                    kind = "value"
                elif name:
                    kind = "function"
                else:
                    kind = "comment"
            row_obj: dict[str, Any] = {
                "cafd_id": cid,
                "address": addr,
                "did_hex": f"0x{addr}",
                "kind": kind,
                "start": st_v,
                "end": en_v,
                "mask": mk_v,
                "value_hex": vh_s,
                "name": name,
                "comment": comment,
                "verified": not _is_unverified_comment(comment),
                "versions": versions,
            }
            if val_vers:
                row_obj["validated_versions"] = val_vers
            if extra_cols:
                row_obj["_extra_cols"] = extra_cols
            row_obj["entry_key"] = self._format_entry_key(row_obj)
            rows.append(row_obj)
        return rows, preserved_comments, True

    def _read_my_names_rows(self, *, raise_on_error: bool = False, strict: bool = False) -> list[dict[str, Any]]:
        rows, _, _ = self._read_my_names_with_meta(raise_on_error=raise_on_error, strict=strict)
        return rows

    def _write_my_names_rows(
        self,
        rows: list[dict[str, Any]],
        *,
        preserved_comments: list[str] | None = None,
    ) -> bool:
        """Atomically writes `names/my_names.tsv`. Removes file only when 0 rows (and no custom comments) remain."""
        path = self.my_names_path
        extra_comments = list(preserved_comments or [])
        if not rows and not extra_comments:
            path.unlink(missing_ok=True)
            return path.exists()
        path.parent.mkdir(parents=True, exist_ok=True)
        lines: list[str] = [_MY_NAMES_HEADER.rstrip("\n")]
        for cm in extra_comments:
            lines.append(cm)
        for r in rows:
            st_s = "" if r["start"] is None else str(int(r["start"]))
            en_s = "" if r["end"] is None else str(int(r["end"]))
            mk_s = "" if r["start"] is None else norm_mask_bin(r["mask"])
            vh_s = r.get("value_hex") or ""
            cols = [
                r["cafd_id"],
                r["address"],
                st_s,
                en_s,
                mk_s,
                vh_s,
                _sanitize_tsv_cell(r.get("name", "")),
                _sanitize_tsv_cell(r.get("comment", "")),
            ]
            ver = _sanitize_tsv_cell(r.get("versions", ""))
            val_ver = _sanitize_tsv_cell(r.get("validated_versions", ""))
            extra_c = r.get("_extra_cols") or []
            if extra_c:
                cols.append(ver)
                cols.append(val_ver)
                cols.extend(str(c) for c in extra_c)
            elif val_ver:
                cols.append(ver)
                cols.append(val_ver)
            elif ver:
                cols.append(ver)
            lines.append("\t".join(cols))
        content = "\n".join(lines) + "\n"
        atomic_write_text(path, content, encoding="utf-8")
        return True

    @staticmethod
    def _public_row(row: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in row.items() if not k.startswith("_")}

    @staticmethod
    def _check_local_version_overlap(
        existing_rows: list[dict[str, Any]],
        new_row: dict[str, Any],
        *,
        idx_e: int,
    ) -> None:
        """Detects conflicting overlapping version ranges among local entries (P1-40)."""
        new_coord = (
            new_row["cafd_id"],
            new_row["address"],
            new_row["start"],
            new_row["end"],
            new_row["mask"],
            new_row["value_hex"],
        )
        new_ver = new_row.get("versions", "")
        new_name = (new_row.get("name") or "").strip()
        new_verified = bool(new_row.get("verified"))
        if not new_name:
            return
        for ex in existing_rows:
            ex_coord = (
                ex["cafd_id"],
                ex["address"],
                ex["start"],
                ex["end"],
                ex["mask"],
                ex["value_hex"],
            )
            if ex_coord != new_coord:
                continue
            ex_ver = ex.get("versions", "")
            if ex_ver == new_ver:
                continue
            ex_name = (ex.get("name") or "").strip()
            if not ex_name or ex_name == new_name:
                continue
            if bool(ex.get("verified")) != new_verified:
                continue
            if not version_specs_overlap(new_ver, ex_ver):
                continue
            # Strict subset refinement (e.g. '063' refining '062-064') is deterministic via specificity precedence;
            # non-nested partial overlaps (e.g. '062-063' vs '063-064') or equal-span overlaps are ambiguous and rejected.
            new_span = version_spec_span_size(new_ver)
            ex_span = version_spec_span_size(ex_ver)
            is_strict_refinement = (
                (new_span < ex_span and version_spec_is_subset(new_ver, ex_ver))
                or (ex_span < new_span and version_spec_is_subset(ex_ver, new_ver))
            )
            if not is_strict_refinement:
                raise ValueError(
                    f"Entry #{idx_e}: ambiguous overlapping local version range '{new_ver or '*'}' (name='{new_name}') "
                    f"conflicts with existing local range '{ex_ver or '*'}' (name='{ex_name}') at 0x{new_row['address']}; "
                    "use disjoint ranges or a strict sub-range refinement."
                )

    def save_custom_names(
        self,
        caf_id: str,
        entries: list[dict[str, Any]],
        *,
        caf_structure: dict[str, Any] | None = None,
        force_override_verified: bool = False,
    ) -> dict[str, Any]:
        """Saves or updates discovered CAFD group/function/value/comment rows in `names/my_names.tsv`.

        Protects existing verified official names (`bmw_untrimmed`, `community_tsv`, `community_versioned`,
        `contributed_xml`) unless `force_override_verified=True`. Reloads cache immediately.
        """
        cid = extract_cafd_id(caf_id)
        if not cid:
            raise ValueError(f"Invalid caf_id '{caf_id}'; expected 8-hex CAFD ID or full cafd_XXXXXXXX.caf.YYY_ZZZ_WWW.")
        if not entries or not isinstance(entries, list):
            raise ValueError("entries must be a non-empty list of OpenCAFDMap name definitions.")

        caf_ver = extract_cafd_version(caf_id)
        caf_ver_str = extract_cafd_version_str(caf_id)
        lhash_by_addr = build_layout_hashes(caf_structure)

        # Phase 1: strictly validate and canonicalize the ENTIRE batch before mutating TSV (P1-35, P1-36, P1-37, P1-40)
        prepared: list[tuple[int, dict[str, Any]]] = []
        batch_by_key: dict[tuple[str, str, int | None, int | None, str, str, str], dict[str, Any]] = {}
        for idx_e, raw in enumerate(entries):
            if not isinstance(raw, dict):
                raise ValueError(f"Entry #{idx_e} must be a dict.")
            addr, st_v, en_v, mk_v, vh_s = self._parse_custom_entry_key(cid, raw, idx_e)

            name = _sanitize_tsv_cell(
                raw.get("name") or raw.get("function_name") or raw.get("group_name") or raw.get("option_name") or ""
            )
            if name and is_trimmed_name(name):
                raise ValueError(f"Entry #{idx_e}: refusing to save trimmed dot placeholder '{name}' as a discovered name.")

            comment_raw = _sanitize_tsv_cell(raw.get("comment") or raw.get("evidence") or "")
            if not comment_raw:
                raise ValueError(
                    f"Entry #{idx_e}: non-empty 'comment' explaining provenance/evidence is required "
                    "(e.g. 'BimmerCode diff', 'FA SA5AS comparison', 'tested live on F48', 'IDA firmware RE')."
                )
            if not name and st_v is None:
                raise ValueError(f"Entry #{idx_e}: group entry requires a non-empty 'name'.")
            if not name and vh_s:
                raise ValueError(f"Entry #{idx_e}: value entry (value_hex={vh_s!r}) requires a non-empty 'name'.")

            verified = _parse_strict_bool(raw.get("verified", False), "verified", idx_e)
            if not verified and not _is_unverified_comment(comment_raw):
                comment = f"{comment_raw} [unverified]"
            elif verified and _is_unverified_comment(comment_raw):
                comment = re.sub(r"\s*\[\s*unverified\s*\]", "", comment_raw, flags=re.I).strip() or comment_raw
                if _is_unverified_comment(comment):
                    raise ValueError(
                        f"Entry #{idx_e}: comment contains 'unverified' while verified=True; remove 'unverified' or set verified=False."
                    )
            else:
                comment = comment_raw

            versions = validate_versions_spec(str(raw.get("versions") or ""))
            validated_versions = validate_versions_spec(str(raw.get("validated_versions") or ""))

            # P1-35: When PSdZ caf_structure & version are provided, reject versions excluding caf_ver,
            # and for wider verified ranges keep validated_versions strictly scoped to caf_ver_str.
            if caf_structure is not None and caf_ver is not None:
                if versions and not version_matches_spec(caf_ver, versions):
                    raise ValueError(
                        f"Entry #{idx_e}: explicit versions '{versions}' excludes PSdZ-validated CAFD version '{caf_ver_str}'."
                    )
                if verified and versions and not version_spec_is_exact_single(versions, caf_ver):
                    validated_versions = validated_versions or caf_ver_str
                elif verified and not versions and caf_ver_str:
                    versions = caf_ver_str

            kind = "group" if st_v is None else ("value" if vh_s else ("function" if name else "comment"))
            new_row: dict[str, Any] = {
                "cafd_id": cid,
                "address": addr,
                "did_hex": f"0x{addr}",
                "kind": kind,
                "start": st_v,
                "end": en_v,
                "mask": mk_v,
                "value_hex": vh_s,
                "name": name,
                "comment": comment,
                "verified": verified,
                "versions": versions,
            }
            if validated_versions:
                new_row["validated_versions"] = validated_versions
            new_row["entry_key"] = self._format_entry_key(new_row)

            rk = self._row_key(new_row)
            if rk in batch_by_key and batch_by_key[rk]["name"] != new_row["name"]:
                raise ValueError(
                    f"Entry #{idx_e}: conflicting duplicate key within batch for 0x{addr} "
                    f"('{batch_by_key[rk]['name']}' vs '{new_row['name']}')."
                )
            self._check_local_version_overlap([r for _, r in prepared], new_row, idx_e=idx_e)
            batch_by_key[rk] = new_row
            prepared.append((idx_e, new_row))

        with self._lock, _cross_process_file_lock(self.my_names_path.with_suffix(".tsv.lock")):
            existing_tbl = self.get_table(cid)
            # P1-39: Strict UTF-8 & line-by-line read before ANY modification
            current_rows, preserved_comments, _ = self._read_my_names_with_meta(raise_on_error=True, strict=True)
            row_by_key = {self._row_key(r): idx for idx, r in enumerate(current_rows)}

            # Check P1-40 overlaps against existing local rows before mutating anything
            for idx_e, new_row in prepared:
                self._check_local_version_overlap(current_rows, new_row, idx_e=idx_e)

            saved_items: list[dict[str, Any]] = []
            skipped_conflicts: list[dict[str, Any]] = []

            for idx_e, new_row in prepared:
                addr = new_row["address"]
                st_v = new_row["start"]
                en_v = new_row["end"]
                mk_v = new_row["mask"]
                vh_s = new_row["value_hex"]
                name = new_row["name"]
                versions = new_row["versions"]

                # Protect verified official OpenCAFDMap names from accidental overwrite
                if existing_tbl is not None and name and not force_override_verified:
                    off_hit = existing_tbl.resolve_official_verified(
                        addr,
                        lhash_by_addr.get(addr, ""),
                        st_v,
                        en_v,
                        mk_v,
                        vh_s,
                        caf_version=(None if not versions else caf_ver),
                        versions_spec=versions,
                    )
                    if off_hit is not None:
                        skipped_conflicts.append({
                            "entry_index": idx_e,
                            "did_hex": f"0x{addr}",
                            "start": st_v,
                            "end": en_v,
                            "mask": mk_v or None,
                            "value_hex": vh_s or None,
                            "requested_name": name,
                            "existing_official_name": off_hit.name,
                            "existing_source": off_hit.source,
                            "reason": "Verified official/community name already exists (pass force_override_verified=True to override).",
                        })
                        continue

                rk = self._row_key(new_row)
                if rk in row_by_key:
                    old_extra = current_rows[row_by_key[rk]].get("_extra_cols")
                    if old_extra and "_extra_cols" not in new_row:
                        new_row["_extra_cols"] = old_extra
                    current_rows[row_by_key[rk]] = new_row
                    action = "updated"
                else:
                    row_by_key[rk] = len(current_rows)
                    current_rows.append(new_row)
                    action = "added"
                item_out = {**self._public_row(new_row), "action": action}
                if new_row.get("versions"):
                    item_out["declared_versions"] = new_row["versions"]
                saved_items.append(item_out)

            if saved_items:
                self._write_my_names_rows(current_rows, preserved_comments=preserved_comments)
                self.reload()

        return {
            "ok": bool(saved_items) or not skipped_conflicts,
            "cafd_id": cid,
            "file": str(self.my_names_path),
            "saved_count": len(saved_items),
            "saved": saved_items,
            "skipped_verified_conflicts": skipped_conflicts,
            "total_custom_entries": len(current_rows),
        }

    def list_custom_names(
        self,
        *,
        caf_id: str = "",
        did_hex: Any = "",
        query: str = "",
        offset: int = 0,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Lists entries stored in `names/my_names.tsv` with optional CAFD/DID/text filtering and offset pagination (P2-11, P2-12)."""
        cid_f = ""
        if caf_id and str(caf_id).strip():
            cid_f = extract_cafd_id(caf_id)
            if not cid_f:
                return {"ok": False, "error": f"Invalid caf_id filter '{caf_id}': expected 8-hex CAFD identifier."}
        addr_f = ""
        if did_hex is not None and (not isinstance(did_hex, str) or did_hex.strip()):
            addr_f = normalize_did(did_hex, with_prefix=False, strict=True)
            if not addr_f:
                return {"ok": False, "error": f"Invalid did_hex filter '{did_hex}': expected hex DID/group address."}
        try:
            off = parse_strict_int(offset, field_name="offset", min_value=0)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        try:
            lim_i = parse_strict_int(limit, field_name="limit")
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        q = (query or "").strip().lower()
        cap = max(1, min(lim_i, 500))
        with self._lock:
            try:
                rows, _, file_exists = self._read_my_names_with_meta(raise_on_error=True, strict=False)
            except (OSError, ValueError) as exc:
                return {
                    "ok": False,
                    "error_code": "ERR_MY_NAMES_UNREADABLE",
                    "error": f"Failed to read custom names file '{self.my_names_path}': {exc}",
                    "file": str(self.my_names_path),
                }
        matched: list[dict[str, Any]] = []
        for r in rows:
            if cid_f and r["cafd_id"] != cid_f:
                continue
            if addr_f and r["address"] != addr_f:
                continue
            if q:
                hay = f"{r['cafd_id']} {r['did_hex']} {r['name']} {r['comment']} {r['value_hex']} {r['versions']}".lower()
                if q not in hay:
                    continue
            matched.append(self._public_row(r))
        page = matched[off : off + cap]
        return {
            "ok": True,
            "file": str(self.my_names_path),
            "file_exists": file_exists,
            "total_custom_entries": len(rows),
            "matched_count": len(matched),
            "offset": off,
            "limit": cap,
            "returned_count": len(page),
            "truncated": (off + len(page)) < len(matched),
            "entries": page,
        }

    def delete_custom_names(self, caf_id: str, entries: list[dict[str, Any]]) -> dict[str, Any]:
        """Deletes matching entries from `names/my_names.tsv` and removes the file if 0 rows remain (P1-36..P1-39)."""
        cid = extract_cafd_id(caf_id)
        if not cid:
            raise ValueError(f"Invalid caf_id '{caf_id}'.")
        if not entries or not isinstance(entries, list):
            raise ValueError("entries must be a non-empty list of entry keys to delete.")

        caf_ver_str = extract_cafd_version_str(caf_id)

        # Phase 1: strictly parse and validate ALL delete requests BEFORE reading/modifying TSV (P1-36, P1-37, P1-38)
        # Each spec: (exact_key_or_None, coord_tuple_or_None, explicit_scope_bool, req_label)
        parsed_requests: list[tuple[tuple[str, str, int | None, int | None, str, str, str] | None, tuple[str, str, int | None, int | None, str, str] | None, str]] = []
        for idx_e, raw in enumerate(entries):
            if not isinstance(raw, dict):
                raise ValueError(f"Entry #{idx_e} must be a dict.")
            raw_ek = raw.get("entry_key")
            has_ek = raw_ek is not None and str(raw_ek).strip() != ""
            has_did_field = any(
                (k in raw and raw[k] is not None and (not isinstance(raw[k], str) or raw[k].strip() != ""))
                for k in ("did_hex", "address", "group", "did", "group_id", "storage_did")
            )
            if has_ek:
                ek_tuple = self._parse_entry_key(str(raw_ek), expected_cid=cid, idx_e=idx_e)
                if has_did_field:
                    addr, st_v, en_v, mk_v, vh_s = self._parse_custom_entry_key(cid, raw, idx_e)
                    if (cid, addr, st_v, en_v, mk_v, vh_s) != ek_tuple[:6]:
                        raise ValueError(
                            f"Entry #{idx_e}: entry_key '{raw_ek}' conflicts with provided coordinates/mask."
                        )
                if "versions" in raw and raw["versions"] is not None:
                    req_v = validate_versions_spec(str(raw["versions"]))
                    if req_v != ek_tuple[6]:
                        raise ValueError(
                            f"Entry #{idx_e}: entry_key versions '{ek_tuple[6]}' conflicts with provided versions '{req_v}'."
                        )
                parsed_requests.append((ek_tuple, None, self._format_entry_key(ek_tuple)))
                continue

            addr, st_v, en_v, mk_v, vh_s = self._parse_custom_entry_key(cid, raw, idx_e)
            has_explicit_versions = "versions" in raw and raw["versions"] is not None
            is_explicit_unversioned = _parse_strict_bool(raw.get("unversioned", False), "unversioned", idx_e)
            if has_explicit_versions:
                ver = validate_versions_spec(str(raw["versions"]))
                if is_explicit_unversioned and ver:
                    raise ValueError(
                        f"Entry #{idx_e}: conflicting unversioned=True and non-empty versions='{ver}'."
                    )
                exact_k = (cid, addr, st_v, en_v, mk_v, vh_s, ver)
                parsed_requests.append((exact_k, None, self._format_entry_key(exact_k)))
            elif is_explicit_unversioned:
                exact_k = (cid, addr, st_v, en_v, mk_v, vh_s, "")
                parsed_requests.append((exact_k, None, self._format_entry_key(exact_k)))
            else:
                coord_k = (cid, addr, st_v, en_v, mk_v, vh_s)
                parsed_requests.append((None, coord_k, f"{cid}|{addr}|{'' if st_v is None else st_v}|{'' if en_v is None else en_v}|{mk_v}|{vh_s}|<unspecified>"))

        with self._lock, _cross_process_file_lock(self.my_names_path.with_suffix(".tsv.lock")):
            # P1-39: Strict UTF-8 & line-by-line read before ANY deletion
            current_rows, preserved_comments, file_exists_before = self._read_my_names_with_meta(
                raise_on_error=True, strict=True
            )
            existing_keys = {self._row_key(r) for r in current_rows}
            rows_by_coord: dict[tuple[str, str, int | None, int | None, str, str], list[dict[str, Any]]] = {}
            for r in current_rows:
                rows_by_coord.setdefault(self._row_key(r)[:6], []).append(r)

            target_keys: set[tuple[str, str, int | None, int | None, str, str, str]] = set()
            unmatched_keys: list[str] = []

            # Resolve all requests & check ambiguity BEFORE modifying anything (P1-38)
            for idx_r, (req_exact_k, req_coord_k, req_label) in enumerate(parsed_requests):
                if req_exact_k is not None:
                    if req_exact_k in existing_keys:
                        target_keys.add(req_exact_k)
                    else:
                        unmatched_keys.append(req_label)
                    continue
                assert req_coord_k is not None
                cands = rows_by_coord.get(req_coord_k, [])
                if not cands:
                    unmatched_keys.append(req_label)
                    continue
                if len(cands) > 1:
                    cand_keys = [self._format_entry_key(c) for c in cands]
                    raise ValueError(
                        f"Entry #{idx_r}: ambiguous delete for {req_coord_k[1]} (multiple version scopes exist: {cand_keys}). "
                        "Specify explicit 'entry_key', explicit 'versions', or versions='' / unversioned=True."
                    )
                only_row = cands[0]
                only_ver = only_row.get("versions", "")
                if only_ver == "":
                    if caf_ver_str:
                        raise ValueError(
                            f"Entry #{idx_r}: ambiguous delete with versioned caf_id '{caf_id}' when only an unversioned "
                            f"entry exists ({self._format_entry_key(only_row)}). Pass explicit versions='' (or unversioned=True) "
                            "or entry_key to delete the unversioned entry intentionally."
                        )
                    target_keys.add(self._row_key(only_row))
                else:
                    if caf_ver_str and only_ver == caf_ver_str:
                        target_keys.add(self._row_key(only_row))
                    else:
                        raise ValueError(
                            f"Entry #{idx_r}: ambiguous delete without versions (only versioned entry "
                            f"{self._format_entry_key(only_row)} exists). Specify explicit 'entry_key' or 'versions'."
                        )

            kept: list[dict[str, Any]] = []
            removed: list[dict[str, Any]] = []
            for r in current_rows:
                if self._row_key(r) in target_keys:
                    removed.append(self._public_row(r))
                else:
                    kept.append(r)
            file_exists = file_exists_before
            if removed:
                file_exists = self._write_my_names_rows(kept, preserved_comments=preserved_comments)
                self.reload()
        return {
            "ok": True,
            "cafd_id": cid,
            "file": str(self.my_names_path),
            "changed": bool(removed),
            "deleted_count": len(removed),
            "deleted": removed,
            "not_found_count": len(unmatched_keys),
            "not_found": unmatched_keys,
            "remaining_custom_entries": len(kept),
            "file_removed": (not file_exists) and bool(removed),
        }

    # ------------------------------------------------------------------
    # High-level enrichment for MCP tools (delegated to enrichment.py)
    # ------------------------------------------------------------------
    def enrich_caf_payload(self, caf_id: str, res: dict[str, Any]) -> dict[str, Any]:
        """Enriches `inspect_caf` (`datagroups`) or `decode_blocks` (`decoded_groups`) in-place before filtering."""
        return _enrich_caf_payload(self, caf_id, res)

    def enrich_diff_result(
        self,
        caf_id: str,
        res: dict[str, Any],
        caf_structure: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Enriches `diff_ncd` (`diffs[]`) and `diff_fa_coding` (`diff_groups[]` / `diffs[]`) with OpenCAFDMap names."""
        return _enrich_diff_result(self, caf_id, res, caf_structure=caf_structure)

    def resolve_symbolic_patches(
        self,
        caf_id: str,
        patches: list[dict[str, Any]],
        caf_structure: dict[str, Any],
        *,
        allow_unverified: bool = False,
        preserve_function_name: bool = False,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
        """Resolves symbolic `function_name` and/or `option_name` in patches on trimmed CAFDs via OpenCAFDMap.

        Fail-closed: if a symbolic `function_name` matches multiple distinct byte coordinates in the CAFD,
        returns an explicit ambiguity error rather than guessing.
        """
        return _resolve_symbolic_patches(
            self,
            caf_id,
            patches,
            caf_structure,
            allow_unverified=allow_unverified,
            preserve_function_name=preserve_function_name,
        )

    def lookup_dtc(self, fault_hex: str, *, ecu_addr: str = "", limit: int = 15) -> dict[str, Any]:
        """Looks up a BMW hex DTC code in OpenCAFDMap's offline DTC fault index."""
        if not self.dtc_index_available:
            return {
                "ok": False,
                "error": "OpenCAFDMap offline DTC index (data/dtc/faults.tsv.gz) is not available.",
                "hits": [],
                "count": 0,
            }
        return self._dtc_index.lookup_dtc(fault_hex, ecu_addr=ecu_addr, limit=limit)

    def lookup_dtc_module(self, ecu_addr: str) -> dict[str, str] | None:
        """Looks up an ECU module title by diagnostic address in OpenCAFDMap's offline DTC module table."""
        if not self.available or not self._dtc_index.modules_path.is_file():
            return None
        return self._dtc_index.lookup_module(ecu_addr)

    def _resolve_typekey_info(self, typekey_or_info: str | Mapping[str, Any] | None) -> dict[str, Any] | None:
        if isinstance(typekey_or_info, str):
            row = self.lookup_typekey(typekey_or_info)
            return dict[str, Any](row) if row is not None else None
        if isinstance(typekey_or_info, Mapping):
            return dict[str, Any](typekey_or_info)
        return None

    def validate_fa_options(
        self,
        typekey_or_info: str | Mapping[str, Any] | None,
        sa_codes: list[str],
        *,
        time_criteria: str = "",
    ) -> dict[str, Any] | None:
        """Validates SA codes against a typekey's factory options list and optional Zeitkriterium."""
        info = self._resolve_typekey_info(typekey_or_info)
        return self._fa_options.validate_fa_options(info, sa_codes, time_criteria=time_criteria)

    def lookup_typekey_options(
        self,
        typekey_or_info: str | Mapping[str, Any] | None,
        *,
        code_filter: str = "",
        time_criteria: str = "",
        limit: int = 100,
    ) -> dict[str, Any]:
        """Returns matching factory options and production windows for a typekey."""
        info = self._resolve_typekey_info(typekey_or_info)
        return self._fa_options.lookup_typekey_options(
            info,
            code_filter=code_filter,
            time_criteria=time_criteria,
            limit=limit,
        )

    def lookup_fp_category(self, cat_id: int) -> str | None:
        """Looks up a human-readable Vehicle Profile (FP) category name by numeric category ID."""
        return self._fp_decoder.lookup_category(cat_id)

    def lookup_fp_criterion(self, crit_id: int, cat_id: int | None = None) -> dict[str, Any] | None:
        """Looks up an offline Vehicle Profile (FP) criterion by ID and optional category ID."""
        return self._fp_decoder.lookup_criterion(crit_id, cat_id=cat_id)

    def enrich_fp_payload(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Non-destructively enriches a `decode_fa_fp` payload with OpenCAFDMap FP criteria labels."""
        return self._fp_decoder.enrich_fp_payload(payload)

    def enrich_fa_decode(
        self,
        res: dict[str, Any],
        sa_codes_hint: list[str] | None = None,
        typekey_hint: str = "",
        series_hint: str = "",
        time_criteria_hint: str = "",
    ) -> dict[str, Any]:
        """Adds offline OpenCAFDMap SA option titles, typekey decode, option-window checks, and FP enrichment to FA payloads."""
        return _enrich_fa_decode(
            self,
            res,
            sa_codes_hint=sa_codes_hint,
            typekey_hint=typekey_hint,
            series_hint=series_hint,
            time_criteria_hint=time_criteria_hint,
        )

    def summary(self) -> dict[str, Any]:
        """Returns lightweight health/inventory statistics for `bridge_doctor` and MCP resources."""
        if not self.available:
            return {"available": False, "root_dir": str(self.root_dir)}
        names_dir = self.root_dir / "names"
        ver_dir = names_dir / "versioned"
        bmw_cnt = self._count_untrimmed_packs("bmw")
        tr_cnt = self._count_untrimmed_packs("transferred")
        names_cnt = len(list(names_dir.rglob("*.tsv"))) if names_dir.is_dir() else 0
        ver_cnt = len(list(ver_dir.glob("*.tsv"))) if ver_dir.is_dir() else 0
        cs_xml_cnt = len(list(self.cheatsheets_dir.glob("*.xml"))) if (self.cheatsheets_dir and self.cheatsheets_dir.is_dir()) else 0
        custom_cnt: int | None
        custom_avail = True
        custom_err = ""
        with self._lock:
            self._ensure_meta()
            try:
                custom_cnt = len(self._read_my_names_rows(raise_on_error=True))
            except (OSError, ValueError) as exc:
                custom_cnt = None
                custom_avail = False
                custom_err = str(exc)
            sa_titles_cnt = len(self._sa_codes)
            typekeys_cnt = len(self._typekeys)
            ecu_cafd_cnt = len(self._ecu_by_cafd)
            series_fa_cnt = len(self._series_codes)
        out: dict[str, Any] = {
            "available": True,
            "root_dir": str(self.root_dir),
            "bmw_untrimmed_cafds": bmw_cnt,
            "transferred_cafds": tr_cnt,
            "community_tsv_files": names_cnt,
            "versioned_tsv_files": ver_cnt,
            "custom_names_count": custom_cnt,
            "custom_names_available": custom_avail,
            "cheatsheet_xml_files": cs_xml_cnt,
            "sa_titles_count": sa_titles_cnt,
            "typekeys_count": typekeys_cnt,
            "ecu_cafd_mappings": ecu_cafd_cnt,
            "series_fa_tables": series_fa_cnt,
            "dtc_index_available": self.dtc_index_available,
            "fa_options_available": self._fa_options.available,
            "fp_decoder_available": self._fp_decoder.available,
        }
        if custom_err:
            out["custom_names_error"] = custom_err
        return out

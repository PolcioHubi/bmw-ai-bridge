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
        self._cs_xml_by_cafd: dict[str, list[tuple[str, int, int, str, str, str, str, str]]] = {}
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
                                    self._cs_xml_by_cafd.setdefault(cid, []).append((addr, st, en, mk, fn_nm, vh, opt_nm, note))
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
                    if not addr or not name:
                        continue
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
                        if name == "?":
                            continue  # upstream: this value exists, but no source names it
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
            if not addr:
                continue
            eff_verified = verified
            if not st_s and not en_s and not mk_s and not vh_s:
                src_label = (
                    ("local_verified" if eff_verified else "local_re_hypothesis")
                    if bucket_kind == "my_names"
                    else bucket_kind
                )
                if name:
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
                        if versions:
                            tbl.my_ver_comments.append((fkey, versions, comment, eff_verified))
                        else:
                            tbl.my_comments.setdefault(fkey, (comment, eff_verified))
                    elif bucket_kind == "community_versioned" and versions:
                        tbl.ver_comm_comments.append((fkey, versions, comment))
                    elif bucket_kind in ("community_tsv", "community_versioned"):
                        tbl.comm_comments.setdefault(fkey, comment)
                if name:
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

        # 5. Live E-Sys XML cheat-sheet fallback (`data/cheatsheets/*.xml`, verified=False)
        for addr, st, en, mk, fn_nm, vh, opt_nm, note in cs_xml_rows:
            fkey = (addr, st, en, mk)
            if note:
                tbl.cs_xml_comments.setdefault(fkey, note)
            if fn_nm:
                tbl.cs_xml_funcs.setdefault(fkey, NameHit(fn_nm, "cheatsheet_xml", False, note))
            if vh and opt_nm:
                tbl.cs_xml_vals.setdefault((addr, st, en, mk, vh), NameHit(opt_nm, "cheatsheet_xml", False, note))

        with self._lock:
            if self._reload_gen == gen_snap:
                self._cafd_cache[cid] = tbl
        return tbl if tbl.has_any() else None

    # ------------------------------------------------------------------
    # Writable local/AI-discovered OpenCAFDMap overlay (`names/my_names.tsv`)
    # ------------------------------------------------------------------
    def _read_my_names_rows(self, *, raise_on_error: bool = False) -> list[dict[str, Any]]:
        path = self.my_names_path
        if not path.is_file():
            return []
        raw_text = ""
        last_err: OSError | None = None
        for attempt in range(5):
            try:
                raw_text = path.read_text(encoding="utf-8", errors="replace")
                last_err = None
                break
            except PermissionError as exc:
                last_err = exc
                if attempt < 4:
                    time.sleep(0.02 * (attempt + 1))
            except OSError as exc:
                last_err = exc
                break
        if last_err is not None:
            if raise_on_error:
                raise last_err
            return []
        rows: list[dict[str, Any]] = []
        for line in re.split(r"\r\n|\n|\r", raw_text):
            if not line or line.startswith("#"):
                continue
            cols = line.split("\t")
            if len(cols) < 7:
                continue
            cid = extract_cafd_id(cols[0])
            addr = norm_did_addr(cols[1])
            if not cid or not addr:
                continue
            st_s = cols[2].strip()
            en_s = cols[3].strip()
            mk_s = cols[4].strip()
            vh_s = norm_value_hex(cols[5])
            name = cols[6].strip()
            comment = cols[7].strip() if len(cols) >= 8 else ""
            versions = cols[8].strip() if len(cols) >= 9 else ""
            if not st_s and not en_s and not mk_s and not vh_s:
                st_v, en_v, mk_v = None, None, ""
                kind = "group"
            else:
                try:
                    st_v = int(st_s)
                    en_v = int(en_s) if en_s else st_v
                except ValueError:
                    continue
                mk_v = norm_mask_bin(mk_s)
                if vh_s:
                    kind = "value"
                elif name:
                    kind = "function"
                else:
                    kind = "comment"
            rows.append({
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
            })
        return rows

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

    def _write_my_names_rows(self, rows: list[dict[str, Any]]) -> bool:
        """Atomically writes `names/my_names.tsv`. Removes file if `rows` is empty. Returns True if file exists after."""
        path = self.my_names_path
        if not rows:
            path.unlink(missing_ok=True)
            return path.exists()
        path.parent.mkdir(parents=True, exist_ok=True)
        lines: list[str] = [_MY_NAMES_HEADER.rstrip("\n")]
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
            if ver:
                cols.append(ver)
            lines.append("\t".join(cols))
        content = "\n".join(lines) + "\n"
        atomic_write_text(path, content, encoding="utf-8")
        return True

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
        lhash_by_addr = build_layout_hashes(caf_structure)

        with self._lock, _cross_process_file_lock(self.my_names_path.with_suffix(".tsv.lock")):
            existing_tbl = self.get_table(cid)
            current_rows = self._read_my_names_rows(raise_on_error=True)
            row_by_key = {self._row_key(r): idx for idx, r in enumerate(current_rows)}

            saved_items: list[dict[str, Any]] = []
            skipped_conflicts: list[dict[str, Any]] = []

            for idx_e, raw in enumerate(entries):
                if not isinstance(raw, dict):
                    raise ValueError(f"Entry #{idx_e} must be a dict.")
                addr = norm_did_addr(raw.get("did_hex") or raw.get("address") or raw.get("group") or raw.get("did"))
                if not addr or not re.fullmatch(r"[0-9A-F]{4,8}", addr):
                    raise ValueError(f"Entry #{idx_e}: valid did_hex/address (e.g. '0x3221' or '3221') is required.")

                raw_start = raw.get("start")
                raw_end = raw.get("end")
                raw_mask = raw.get("mask")
                raw_mask_bin = raw.get("mask_bin")
                has_raw_end = raw_end is not None and str(raw_end).strip() != ""
                has_raw_mask = (raw_mask is not None and str(raw_mask).strip() != "") or (
                    raw_mask_bin is not None and str(raw_mask_bin).strip() != ""
                )
                if raw_start is None or str(raw_start).strip() == "":
                    if has_raw_end or has_raw_mask:
                        raise ValueError(f"Entry #{idx_e}: end/mask cannot be specified without start coordinate.")
                    st_v: int | None = None
                    en_v: int | None = None
                    mk_v = ""
                else:
                    st_v = _parse_strict_int(raw_start, "start", idx_e)
                    if not has_raw_end:
                        en_v = st_v
                    else:
                        en_v = _parse_strict_int(raw_end, "end", idx_e)
                    if st_v < 0 or en_v < st_v:
                        raise ValueError(f"Entry #{idx_e}: invalid byte range start={st_v}, end={en_v}.")
                    if isinstance(raw_mask, bool) or isinstance(raw_mask_bin, bool):
                        raise ValueError(
                            f"Entry #{idx_e}: invalid boolean mask ({raw_mask!r}/{raw_mask_bin!r})."
                        )
                    has_m_only = raw_mask is not None and str(raw_mask).strip() != ""
                    has_mb_only = raw_mask_bin is not None and str(raw_mask_bin).strip() != ""
                    if has_m_only and has_mb_only:
                        mk_from_m = norm_mask_bin(raw_mask, default="")
                        mk_from_mb = norm_mask_bin(raw_mask_bin, default="")
                        if not mk_from_m or not mk_from_mb or mk_from_m != mk_from_mb:
                            raise ValueError(
                                f"Entry #{idx_e}: invalid or conflicting mask ({raw_mask!r}) and mask_bin ({raw_mask_bin!r})."
                            )
                        mk_v = mk_from_mb
                    elif has_raw_mask:
                        mk_v = norm_mask_bin(raw_mask, raw_mask_bin, default="")
                    else:
                        mk_v = "11111111b"
                    if has_raw_mask and (not re.fullmatch(r"[01]+b", mk_v) or "1" not in mk_v):
                        raise ValueError(
                            f"Entry #{idx_e}: invalid or zero mask ({raw_mask!r}/{raw_mask_bin!r}); expected non-zero binary or hex bitmask."
                        )

                raw_vh = raw.get("value_hex")
                has_raw_vh = raw_vh is not None and str(raw_vh).strip() != ""
                vh_s = norm_value_hex(raw_vh)
                if has_raw_vh and not vh_s:
                    raise ValueError(f"Entry #{idx_e}: invalid value_hex ({raw_vh!r}); expected valid hex bytes.")
                if vh_s and st_v is None:
                    raise ValueError(f"Entry #{idx_e}: value_hex requires start/end/mask coordinates.")

                name = _sanitize_tsv_cell(raw.get("name") or raw.get("function_name") or raw.get("group_name") or raw.get("option_name") or "")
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
                rk = self._row_key(new_row)
                if rk in row_by_key:
                    current_rows[row_by_key[rk]] = new_row
                    action = "updated"
                else:
                    row_by_key[rk] = len(current_rows)
                    current_rows.append(new_row)
                    action = "added"
                saved_items.append({**new_row, "action": action})

            if saved_items:
                self._write_my_names_rows(current_rows)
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
        did_hex: str = "",
        query: str = "",
        limit: int = 100,
    ) -> dict[str, Any]:
        """Lists entries stored in `names/my_names.tsv` with optional CAFD/DID/text filtering."""
        cid_f = ""
        if caf_id and str(caf_id).strip():
            cid_f = extract_cafd_id(caf_id)
            if not cid_f:
                return {"ok": False, "error": f"Invalid caf_id filter '{caf_id}': expected 8-hex CAFD identifier."}
        addr_f = ""
        if did_hex and str(did_hex).strip():
            addr_f = normalize_did(did_hex, with_prefix=False, strict=True)
            if not addr_f:
                return {"ok": False, "error": f"Invalid did_hex filter '{did_hex}': expected hex DID/group address."}
        q = (query or "").strip().lower()
        cap = max(1, min(int(limit), 500))
        with self._lock:
            rows = self._read_my_names_rows()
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
            matched.append(r)
        return {
            "ok": True,
            "file": str(self.my_names_path),
            "file_exists": self.my_names_path.is_file(),
            "total_custom_entries": len(rows),
            "matched_count": len(matched),
            "returned_count": min(len(matched), cap),
            "truncated": len(matched) > cap,
            "entries": matched[:cap],
        }

    def delete_custom_names(self, caf_id: str, entries: list[dict[str, Any]]) -> dict[str, Any]:
        """Deletes matching entries from `names/my_names.tsv` and removes the file if 0 rows remain."""
        cid = extract_cafd_id(caf_id)
        if not cid:
            raise ValueError(f"Invalid caf_id '{caf_id}'.")
        if not entries or not isinstance(entries, list):
            raise ValueError("entries must be a non-empty list of entry keys to delete.")

        target_keys: set[tuple[str, str, int | None, int | None, str, str, str]] = set()
        for idx_e, raw in enumerate(entries):
            if not isinstance(raw, dict):
                raise ValueError(f"Entry #{idx_e} must be a dict.")
            addr = normalize_did(raw.get("did_hex") or raw.get("address") or raw.get("group") or raw.get("did"), with_prefix=False, strict=True)
            if not addr:
                raise ValueError(f"Entry #{idx_e}: valid hex did_hex/address is required.")
            raw_start = raw.get("start")
            raw_end = raw.get("end")
            raw_mask = raw.get("mask")
            raw_mask_bin = raw.get("mask_bin")
            raw_vh = raw.get("value_hex")
            if raw_start is None or str(raw_start).strip() == "":
                if (
                    (raw_end is not None and str(raw_end).strip() != "")
                    or (raw_mask is not None and str(raw_mask).strip() != "")
                    or (raw_mask_bin is not None and str(raw_mask_bin).strip() != "")
                    or (raw_vh is not None and str(raw_vh).strip() != "")
                ):
                    raise ValueError(
                        f"Entry #{idx_e}: end/mask/value_hex cannot be provided when start is omitted (would match group row)."
                    )
                st_v, en_v, mk_v = None, None, ""
            else:
                st_v = _parse_strict_int(raw_start, "start", idx_e)
                en_v = st_v if (raw_end is None or str(raw_end).strip() == "") else _parse_strict_int(raw_end, "end", idx_e)
                if st_v < 0 or en_v < st_v:
                    raise ValueError(f"Entry #{idx_e}: invalid byte range start={st_v}, end={en_v}.")
                if isinstance(raw_mask, bool) or isinstance(raw_mask_bin, bool):
                    raise ValueError(f"Entry #{idx_e}: mask/mask_bin cannot be a boolean.")
                has_explicit_mask = (raw_mask is not None and str(raw_mask).strip() != "") or (
                    raw_mask_bin is not None and str(raw_mask_bin).strip() != ""
                )
                mk_v = norm_mask_bin(raw_mask, raw_mask_bin, default="" if has_explicit_mask else "11111111b")
                if not mk_v:
                    raise ValueError(f"Entry #{idx_e}: invalid mask={raw_mask!r} / mask_bin={raw_mask_bin!r}.")
            vh_s = norm_value_hex(raw_vh)
            if raw_vh is not None and str(raw_vh).strip() != "" and not vh_s:
                raise ValueError(f"Entry #{idx_e}: invalid non-hex value_hex={raw_vh!r} (refusing silent function-row delete).")
            ver = validate_versions_spec(str(raw.get("versions") or ""))
            target_keys.add((cid, addr, st_v, en_v, mk_v, vh_s, ver))

        with self._lock, _cross_process_file_lock(self.my_names_path.with_suffix(".tsv.lock")):
            current_rows = self._read_my_names_rows(raise_on_error=True)
            kept: list[dict[str, Any]] = []
            removed: list[dict[str, Any]] = []
            for r in current_rows:
                if self._row_key(r) in target_keys:
                    removed.append(r)
                else:
                    kept.append(r)
            file_exists = self.my_names_path.is_file()
            if removed:
                file_exists = self._write_my_names_rows(kept)
                self.reload()
        return {
            "ok": True,
            "cafd_id": cid,
            "file": str(self.my_names_path),
            "deleted_count": len(removed),
            "deleted": removed,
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
        with self._lock:
            self._ensure_meta()
            custom_cnt = len(self._read_my_names_rows())
            sa_titles_cnt = len(self._sa_codes)
            typekeys_cnt = len(self._typekeys)
            ecu_cafd_cnt = len(self._ecu_by_cafd)
            series_fa_cnt = len(self._series_codes)
        return {
            "available": True,
            "root_dir": str(self.root_dir),
            "bmw_untrimmed_cafds": bmw_cnt,
            "transferred_cafds": tr_cnt,
            "community_tsv_files": names_cnt,
            "versioned_tsv_files": ver_cnt,
            "custom_names_count": custom_cnt,
            "cheatsheet_xml_files": cs_xml_cnt,
            "sa_titles_count": sa_titles_cnt,
            "typekeys_count": typekeys_cnt,
            "ecu_cafd_mappings": ecu_cafd_cnt,
            "series_fa_tables": series_fa_cnt,
            "dtc_index_available": self.dtc_index_available,
            "fa_options_available": self._fa_options.available,
            "fp_decoder_available": self._fp_decoder.available,
        }

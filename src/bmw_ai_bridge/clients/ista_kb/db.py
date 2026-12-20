from __future__ import annotations

import atexit
import re
import sqlite3
import threading
import time
import weakref
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path
from typing import Any

from ...cafd_norm import parse_strict_int
from ...config import BridgeConfig
from ...file_io import atomic_write_bytes
from .svg import sanitize_svg_bytes
from .xml_decode import (
    _assess_model_validity,
    _decode_xml_payload,
    _decompress_capped,
    _extract_doc_meta,
    _safe_int,
    _strip_xml_readable,
)


def _open_ro(path: Path) -> sqlite3.Connection:
    if not path.exists():
        raise FileNotFoundError(f"ISTA SQLite DB not found: {path}")
    uri = path.resolve().as_uri()
    # check_same_thread=False allows clean cross-thread shutdown close() while still caching per-thread
    con1: sqlite3.Connection | None = None
    try:
        con1 = sqlite3.connect(f"{uri}?mode=ro", uri=True, check_same_thread=False, timeout=5.0)
        con1.execute("PRAGMA query_only = ON")
        con1.execute("PRAGMA busy_timeout = 5000")
        return con1
    except sqlite3.OperationalError:
        if con1 is not None:
            try:
                con1.close()
            except Exception:
                pass
        con2 = sqlite3.connect(f"{uri}?mode=ro&immutable=1", uri=True, check_same_thread=False)
        try:
            con2.execute("PRAGMA query_only = ON")
            return con2
        except Exception:
            try:
                con2.close()
            except Exception:
                pass
            raise


class IstaDbBase:
    """Thread-local read-only SQLite connection pool, FTS5 BM25 search, revision resolution, and stream asset export."""

    def __init__(self, cfg: BridgeConfig) -> None:
        self.cfg = cfg
        self._local = threading.local()
        self._conn_lock = threading.Lock()
        self._all_conns: list[tuple[weakref.ref[threading.Thread], sqlite3.Connection]] = []
        ref = weakref.ref(self)

        def _atexit_close() -> None:
            inst = ref()
            if inst is not None:
                inst.close()

        self._atexit_cb = _atexit_close
        atexit.register(self._atexit_cb)

    @property
    def _lang(self) -> str:
        raw = str(getattr(self.cfg.vehicle, "default_language", "ENGB") or "ENGB").strip().upper()
        return raw if re.fullmatch(r"[A-Z0-9_]{2,16}", raw) else "ENGB"

    @property
    def xml_engb_label(self) -> str:
        return f"xmlvalueprimitive_{self._lang}"

    @property
    def stream_engb_label(self) -> str:
        return f"streamdataprimitive_{self._lang}"

    @property
    def xml_engb_path(self) -> Path:
        return self.cfg.paths.ista_sqlitedbs / f"xmlvalueprimitive_{self._lang}.sqlite"

    @property
    def xml_other_path(self) -> Path:
        return self.cfg.paths.ista_sqlitedbs / "xmlvalueprimitive_OTHER.sqlite"

    @property
    def stream_other_path(self) -> Path:
        return self.cfg.paths.ista_sqlitedbs / "streamdataprimitive_OTHER.sqlite"

    @property
    def stream_engb_path(self) -> Path:
        return self.cfg.paths.ista_sqlitedbs / f"streamdataprimitive_{self._lang}.sqlite"

    def _get_conn(self, path: Path) -> sqlite3.Connection:
        """Returns a thread-local cached read-only SQLite connection for `path` (reaping dead-thread handles)."""
        conns: dict[str, sqlite3.Connection] | None = getattr(self._local, "conns", None)
        if conns is None:
            conns = {}
            self._local.conns = conns
        key = str(path.resolve()) if path.exists() else str(path)
        con = conns.get(key)
        if con is not None:
            try:
                con.execute("SELECT 1")
                return con
            except sqlite3.Error:
                conns.pop(key, None)
                try:
                    con.close()
                except Exception:
                    pass
                with self._conn_lock:
                    self._all_conns = [(tref, c) for (tref, c) in self._all_conns if c is not con]

        con = _open_ro(path)
        conns[key] = con
        cur_tref: weakref.ref[threading.Thread] = weakref.ref(threading.current_thread())
        with self._conn_lock:
            # Prune connections belonging to terminated threads so long-running pools never leak SQLite FDs
            if len(self._all_conns) > 16:
                kept: list[tuple[weakref.ref[threading.Thread], sqlite3.Connection]] = []
                for tref, old_c in self._all_conns:
                    if (t := tref()) is not None and t.is_alive():
                        kept.append((tref, old_c))
                    else:
                        try:
                            old_c.close()
                        except Exception:
                            pass
                self._all_conns = kept
            self._all_conns.append((cur_tref, con))
        return con

    def close(self) -> None:
        """Closes all cached read-only SQLite connections across threads."""
        try:
            atexit.unregister(self._atexit_cb)
        except Exception:
            pass
        with self._conn_lock:
            conns: dict[str, sqlite3.Connection] | None = getattr(self._local, "conns", None)
            if conns:
                for con in list(conns.values()):
                    try:
                        con.close()
                    except Exception:
                        pass
                conns.clear()
            for _, con in self._all_conns:
                try:
                    con.close()
                except Exception:
                    pass
            self._all_conns.clear()

    def _fetch_raw_document(
        self,
        doc_id: str,
        source_db: str = "",
    ) -> tuple[str, str]:
        """Fetches raw decoded XML text and source DB label by exact `doc_id`."""
        fetch_errs: list[str] = []
        self._local.last_fetch_errors = fetch_errs
        doc_id_clean = str(doc_id or "").replace("\x00", "").strip()
        if not doc_id_clean:
            return "", ""

        src_pref = (source_db or "").strip().lower()
        if src_pref in ("other", "xmlvalueprimitive_other"):
            db_order = (
                ("xmlvalueprimitive_OTHER", self.xml_other_path),
                (self.xml_engb_label, self.xml_engb_path),
            )
        else:
            db_order = (
                (self.xml_engb_label, self.xml_engb_path),
                ("xmlvalueprimitive_OTHER", self.xml_other_path),
            )

        # Evaluate newest revision across ALL candidate DBs FIRST so a newer tombstone (deleted=1) in DB #2
        # can NEVER be resurrected by an older live row in DB #1!
        max_tombstone_mod: int | None = None
        live_candidates: list[tuple[int, str, sqlite3.Connection, int, int]] = []
        for idx, (db_label, db_path) in enumerate(db_order):
            if not db_path.exists():
                continue
            try:
                con = self._get_conn(db_path)
                # Fetch lightweight metadata (NO data/compressed_data blobs!) across ALL matching revisions so 51+ versions
                # always select the true newest active revision without reading multi-MB blobs (#80).
                latest_state = self._find_latest_revision_state(con, doc_id_clean)
                if latest_state is None:
                    continue
                win_rowid, win_mod, is_live = latest_state
                if not is_live:
                    if max_tombstone_mod is None or win_mod > max_tombstone_mod:
                        max_tombstone_mod = win_mod
                    continue
                live_candidates.append((idx, db_label, con, win_rowid, win_mod))
            except sqlite3.DatabaseError as exc:
                fetch_errs.append(f"{db_label}: {exc}")
                continue
        if not src_pref and len(live_candidates) > 1:
            live_candidates.sort(key=lambda item: (-item[4], item[0]))
        for _idx, db_label, con, win_rowid, win_mod in live_candidates:
            if max_tombstone_mod is not None and win_mod <= max_tombstone_mod:
                continue
            try:
                best = con.execute(
                    "SELECT data, compressed_data FROM xmlvalueprimitive WHERE rowid = ?",
                    (win_rowid,),
                ).fetchone()
                if best is not None:
                    xml_text = _decode_xml_payload(best[0], best[1])
                    if xml_text:
                        return xml_text, db_label
            except sqlite3.DatabaseError as exc:
                fetch_errs.append(f"{db_label}: {exc}")
                continue
        return "", ""

    @staticmethod
    def _find_latest_revision_state(con: sqlite3.Connection, doc_id: str) -> tuple[int, int, bool] | None:
        """Returns `(rowid, modified, is_live)` for the newest revision of `doc_id` by `(modified, rowid)`, or `None` if absent."""
        esc_id = doc_id.replace('"', '""')
        meta_rows = con.execute(
            "SELECT rowid, id, modified, deleted FROM xmlvalueprimitive WHERE id MATCH ?",
            (f'"{esc_id}"',),
        ).fetchall()
        all_revs = [
            (int(r[0]), _safe_int(r[2], 0), str(r[3]))
            for r in meta_rows
            if str(r[1]) == doc_id
        ]
        if not all_revs:
            return None
        all_revs.sort(key=lambda item: (item[1], item[0]), reverse=True)
        newest_rid, newest_mod, newest_del = all_revs[0]
        return (newest_rid, newest_mod, newest_del in ("0", "", "None"))

    @staticmethod
    def _find_latest_live_revision(con: sqlite3.Connection, doc_id: str) -> tuple[int, int] | None:
        """Returns `(rowid, modified)` for the newest revision of `doc_id` by `(modified, rowid)`, or `None` if tombstoned (`deleted != 0`)."""
        st = IstaDbBase._find_latest_revision_state(con, doc_id)
        if st is None or not st[2]:
            return None
        return (st[0], st[1])

    def _missing_xml_dbs_error(self, **extra: Any) -> dict[str, Any] | None:
        """Returns a standardized error payload when neither language nor OTHER ISTA XML SQLite DB exists."""
        if self.xml_engb_path.exists() or self.xml_other_path.exists():
            return None
        return {
            "ok": False,
            "error": (
                f"No ISTA XML SQLite databases found under {self.cfg.paths.ista_sqlitedbs} "
                f"({self.xml_engb_path.name} / {self.xml_other_path.name})."
            ),
            **extra,
        }

    def _search_ebo_con_dbs(
        self,
        fts_q: str,
        *,
        want_type: str,
        model_filter: str,
        limit: int,
        db_errors: list[str],
    ) -> list[dict[str, Any]]:
        """Runs fallback EBO/CON search across OTHER then primary language DB, filtering explicit model mismatches (#396)."""
        out: list[dict[str, Any]] = []
        for db_p, lbl in (
            (self.xml_other_path, "xmlvalueprimitive_OTHER"),
            (self.xml_engb_path, self.xml_engb_label),
        ):
            try:
                hits = self._search_db(db_p, fts_q, want_type=want_type, limit=limit, source_label=lbl)
            except sqlite3.DatabaseError as exc:
                db_errors.append(f"{lbl}: {exc}")
                continue
            if model_filter:
                hits = [
                    h
                    for h in hits
                    if _assess_model_validity(str(h.get("validity") or ""), h.get("title") or "", model_filter) != "mismatch"
                ]
            if hits:
                out.extend(hits)
            if len(out) >= limit:
                break
        return out

    def _search_db(
        self,
        db_path: Path,
        fts_q: str,
        *,
        want_type: str = "",
        limit: int = 20,
        source_label: str = "",
    ) -> list[dict[str, Any]]:
        if not db_path.exists() or not fts_q:
            return []
        label = source_label or self.xml_engb_label
        con = self._get_conn(db_path)
        lim = max(1, min(limit, 50))
        if want_type in ("TOOL", "INTRO", "HINT"):
            fetch_lim = min(max(lim * 10, 40), 120)
        elif want_type:
            fetch_lim = min(lim * 3, 60)
        else:
            fetch_lim = min(lim * 2, 50)

        # Two-phase BM25 query with progressive batch expansion (#22, #388, #389):
        # Expands candidate window if deleted rows, duplicate revisions, or want_type filtering leave < lim matches.
        by_rowid: dict[int, Any] = {}
        processed_rids: set[int] = set()
        results: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        batch_lim = fetch_lim
        query_deadline = time.monotonic() + 15.0
        con.set_progress_handler(lambda: 1 if time.monotonic() >= query_deadline else 0, 50000)
        try:
            for _pass in range(3):
                rowid_rows = con.execute(
                    "SELECT rowid FROM xmlvalueprimitive "
                    "WHERE xmlvalueprimitive MATCH ? "
                    "ORDER BY bm25(xmlvalueprimitive) "
                    "LIMIT ?",
                    (fts_q, batch_lim),
                ).fetchall()
                if not rowid_rows:
                    return []
                rids = [r[0] for r in rowid_rows]
                new_rids = [rid for rid in rids if rid not in by_rowid]
                if new_rids:
                    placeholders = ",".join("?" for _ in new_rids)
                    raw_rows = con.execute(
                        f"SELECT rowid, id, deleted, substr(data, 1, 8000), "
                        f"CASE WHEN data IS NULL OR length(data) = 0 OR trim(substr(data, 1, 256)) = '' THEN compressed_data ELSE NULL END, modified "
                        f"FROM xmlvalueprimitive WHERE rowid IN ({placeholders})",
                        new_rids,
                    ).fetchall()
                    for r in raw_rows:
                        by_rowid[r[0]] = r

                for rid in rids:
                    if rid in processed_rids:
                        continue
                    processed_rids.add(rid)
                    row = by_rowid.get(rid)
                    if row is None:
                        continue
                    _, doc_id, deleted, data_head, cdata, mod_val = row
                    if str(deleted) not in ("0", "", "None"):
                        continue
                    sid = str(doc_id)
                    if sid in seen_ids:
                        continue
                    # Lightweight metadata check for newer revision or tombstone of this doc_id (#58)
                    latest_rev = self._find_latest_live_revision(con, sid)
                    if latest_rev is None:
                        seen_ids.add(sid)
                        continue
                    win_rid, win_mod = latest_rev
                    if (win_mod, win_rid) > (_safe_int(mod_val, 0), int(rid)):
                        # Verify the newer active revision still matches the search query (#58)
                        still_matches = con.execute(
                            "SELECT 1 FROM xmlvalueprimitive WHERE rowid = ? AND xmlvalueprimitive MATCH ?",
                            (win_rid, fts_q),
                        ).fetchone()
                        if still_matches is None:
                            seen_ids.add(sid)
                            continue
                        nr = con.execute(
                            "SELECT substr(data, 1, 8000), "
                            "CASE WHEN data IS NULL OR length(data) = 0 OR trim(substr(data, 1, 256)) = '' THEN compressed_data ELSE NULL END "
                            "FROM xmlvalueprimitive WHERE rowid = ?",
                            (win_rid,),
                        ).fetchone()
                        if nr is not None:
                            data_head, cdata = nr[0], nr[1]
                    xml_text = _decode_xml_payload(data_head, cdata)
                    if not xml_text:
                        continue
                    meta = _extract_doc_meta(xml_text)

                    # Enforce accurate doc_type filtering (while allowing multi-container types like AZD/SBS/TD)
                    if want_type:
                        full_up = xml_text.upper()
                        head_up = full_up[:1800]
                        if want_type == "AZD":
                            has_tigh_in_head = (
                                meta["doc_type"] in ("AZD", "REP")
                                or "INCLUDE_TIGHTENING" in full_up
                                or "TIGHTENING_DATA" in full_up
                                or "TIGHTENINGTORQUE" in full_up
                                or "<TIGH:" in full_up
                            )
                            if not has_tigh_in_head and cdata is None and data_head is not None and len(data_head) >= 8000:
                                # Long uncompressed doc (including UTF-16 BLOBs) may carry tightening markers past the 8000-byte preview
                                full_row = con.execute(
                                    "SELECT data FROM xmlvalueprimitive WHERE rowid = ?",
                                    (win_rid,),
                                ).fetchone()
                                if full_row is not None and full_row[0] is not None:
                                    full_doc_up = _decode_xml_payload(full_row[0], None).upper()
                                    has_tigh_in_head = (
                                        "<TIGH:" in full_doc_up
                                        or "INCLUDE_TIGHTENING" in full_doc_up
                                        or "TIGHTENING_DATA" in full_doc_up
                                        or "TIGHTENINGTORQUE" in full_doc_up
                                    )
                            if not has_tigh_in_head:
                                continue
                        elif want_type == "TD":
                            if (
                                meta["doc_type"] != "TD"
                                and "TD_GENERAL" not in head_up
                                and "TD_OVERVIEW" not in head_up
                                and "TECHNICALDATA" not in head_up
                            ):
                                continue
                        elif want_type == "SBS":
                            pass  # Operating fluids span SIT (SI-ENCLOSURE/SERVICEDOCUMENT), TD, REP, INTRO
                        elif meta["doc_type"] != want_type:
                            continue

                    seen_ids.add(sid)
                    snippet = _strip_xml_readable(xml_text[:4000])[:280]
                    item: dict[str, Any] = {
                        "doc_id": sid,
                        "source_db": label,
                        "doc_type": meta["doc_type"],
                        "root_tag": meta["root_tag"],
                        "title": meta["title"],
                        "snippet": snippet,
                    }
                    if meta["validity"]:
                        item["validity"] = meta["validity"]
                    if meta["aw_number"]:
                        item["aw_number"] = meta["aw_number"]
                    results.append(item)
                    if len(results) >= lim:
                        break

                if len(results) >= lim or len(rowid_rows) < batch_lim:
                    break
                batch_lim = min(batch_lim * 4, 800)
        finally:
            con.set_progress_handler(None, 0)
        return results

    def export_stream_asset(
        self,
        stream_id: int,
        *,
        out_dir: Path | None = None,
        max_bytes: int | None = None,
    ) -> dict[str, Any]:
        try:
            sid_int = parse_strict_int(
                stream_id,
                field_name="stream_id",
                min_value=1,
                max_value=9_223_372_036_854_775_807,
            )
        except ValueError:
            return {"ok": False, "error": f"Invalid stream_id '{stream_id}' (must be a positive 64-bit integer)"}

        # Pick the newest revision WITHIN each SQLite DB by (modified, rowid), then compare DB winners
        # strictly by modified (never comparing unrelated rowids across two separate SQLite files!).
        # On equal modified across DBs, a tombstone wins over live; otherwise DB priority (OTHER then LANG) breaks ties.
        db_winners: list[tuple[int, int, str, bytes | None, bool]] = []  # (r_mod, db_prio, label, r_blob, r_live)
        stream_db_errors: list[str] = []
        for db_idx, (label, db_path) in enumerate(
            (
                ("streamdataprimitive_OTHER", self.stream_other_path),
                (self.stream_engb_label, self.stream_engb_path),
            )
        ):
            if not db_path.exists():
                continue
            try:
                con = self._get_conn(db_path)
                rows = con.execute(
                    "SELECT rowid, stream, modified, deleted FROM streamdataprimitive WHERE id = ?",
                    (sid_int,),
                ).fetchall()
            except (OverflowError, sqlite3.DatabaseError) as exc:
                stream_db_errors.append(f"{label}: {exc}")
                continue
            local_best: tuple[int, int, bytes | None, bool] | None = None
            for r in rows:
                r_rid = int(r[0])
                r_mod = _safe_int(r[2], 0)
                r_live = str(r[3]) in ("0", "", "None")
                r_blob = bytes(r[1]) if (r_live and r[1]) else None
                if local_best is None or (r_mod, r_rid) > (local_best[0], local_best[1]):
                    local_best = (r_mod, r_rid, r_blob, r_live)
            if local_best is not None:
                db_winners.append((local_best[0], -db_idx, label, local_best[2], local_best[3]))

        best_entry: tuple[int, int, str, bytes | None, bool] | None = None
        if db_winners:
            # Sort key: highest modified first; on tie, tombstone (not r_live) beats live; then earlier DB priority
            best_entry = max(db_winners, key=lambda e: (e[0], 0 if e[4] else 1, e[1]))

        blob: bytes | None = best_entry[3] if (best_entry is not None and best_entry[4]) else None
        source_db = best_entry[2] if best_entry is not None else ""

        if blob is None:
            if stream_db_errors:
                return {
                    "ok": False,
                    "stream_id": sid_int,
                    "error": f"Stream DB query failed for {sid_int}: {'; '.join(stream_db_errors)}",
                }
            return {"ok": False, "error": f"Stream ID {sid_int} not found in streamdataprimitive OTHER/{self._lang}"}

        raw = blob
        is_common_zlib = len(blob) >= 2 and blob[:2] in (b"\x78\x9c", b"\x78\xda", b"\x78\x01", b"\x78\x5e")
        is_valid_zlib = (
            len(blob) >= 2
            and (blob[0] & 0x0F) == 8
            and (blob[0] >> 4) <= 7
            and (((blob[0] << 8) | blob[1]) % 31) == 0
        )
        if blob[:2] == b"\x1f\x8b":
            try:
                raw = _decompress_capped(blob, wbits=16 + zlib.MAX_WBITS)
            except Exception as exc:
                return {"ok": False, "stream_id": sid_int, "error": f"Corrupt/truncated gzip stream {sid_int}: {exc}"}
        elif is_valid_zlib:
            try:
                raw = _decompress_capped(blob, wbits=zlib.MAX_WBITS)
            except ValueError as exc:
                # Safety cap overflow or truncated stream on genuine 0x78 zlib header must fail closed
                if is_common_zlib or "exceeds" in str(exc).lower():
                    return {"ok": False, "stream_id": sid_int, "error": f"Corrupt/truncated zlib stream {sid_int}: {exc}"}
                raw = blob
            except zlib.error as exc:
                # Non-0x78 2-byte pairs (e.g. ASCII b"(S...") can match RFC 1950 mod-31 by coincidence: treat as raw uncompressed bytes
                if is_common_zlib:
                    return {"ok": False, "stream_id": sid_int, "error": f"Corrupt/truncated zlib stream {sid_int}: {exc}"}
                raw = blob

        if max_bytes is not None and len(raw) > max_bytes:
            return {
                "ok": False,
                "stream_id": sid_int,
                "budget_exceeded": True,
                "size_bytes": len(raw),
                "error": f"Stream ID {sid_int} ({len(raw)} bytes) exceeds remaining media budget ({max_bytes} bytes).",
            }

        ext = ".bin"
        head = raw[:512]
        head_low = head.lower()
        if head.startswith(b"\x89PNG"):
            ext = ".png"
        elif head.startswith(b"\xff\xd8\xff"):
            ext = ".jpg"
        elif head.startswith(b"GIF8"):
            ext = ".gif"
        elif head.startswith(b"RIFF") and b"WEBP" in head[:16]:
            ext = ".webp"
        elif head.startswith(b"BM"):
            ext = ".bmp"
        elif head.startswith(b"%PDF"):
            ext = ".pdf"
        elif head.startswith(b"PK\x03\x04"):
            ext = ".zip"
        elif b"<svg" in head_low:
            ext = ".svg"
        elif b"<?xml" in head_low:
            ext = ".xml"
        elif b"begmf" in head_low:
            ext = ".cgm"

        if ext == ".svg":
            try:
                raw = sanitize_svg_bytes(raw)
            except (ET.ParseError, ValueError) as exc:
                return {
                    "ok": False,
                    "stream_id": sid_int,
                    "error": f"Stream ID {sid_int} SVG sanitization failed: {exc}",
                }
            if max_bytes is not None and len(raw) > max_bytes:
                return {
                    "ok": False,
                    "stream_id": sid_int,
                    "budget_exceeded": True,
                    "size_bytes": len(raw),
                    "error": f"Stream ID {sid_int} ({len(raw)} bytes) exceeds remaining media budget ({max_bytes} bytes).",
                }

        target_dir = out_dir or self.cfg.paths.exports_dir
        out_p = target_dir / f"ista_stream_{sid_int}{ext}"
        atomic_write_bytes(out_p, raw)
        return {
            "ok": True,
            "stream_id": sid_int,
            "source_db": source_db,
            "size_bytes": len(raw),
            "extension": ext,
            "path": str(out_p),
        }

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .models import NameHit
from .versions import (
    _is_unverified_comment,
    norm_did_addr,
    norm_mask_bin,
    norm_value_hex,
    version_matches_spec,
    version_spec_span_size,
    version_specs_overlap,
)


@dataclass
class _CafdTable:
    """Per-CAFD indexed name tables from OpenCAFDMap (lazy-loaded)."""

    cafd_id: str
    # Local / AI-discovered overlay (`names/my_names.tsv`) — verified vs RE hypothesis + optional version ranges
    my_ver_v_groups: list[tuple[str, str, NameHit]] = field(default_factory=list)
    my_ver_v_funcs: list[tuple[tuple[str, int, int, str], str, NameHit]] = field(default_factory=list)
    my_ver_v_vals: list[tuple[tuple[str, int, int, str, str], str, NameHit]] = field(default_factory=list)
    my_v_groups: dict[str, NameHit] = field(default_factory=dict)
    my_v_funcs: dict[tuple[str, int, int, str], NameHit] = field(default_factory=dict)
    my_v_vals: dict[tuple[str, int, int, str, str], NameHit] = field(default_factory=dict)

    my_ver_u_groups: list[tuple[str, str, NameHit]] = field(default_factory=list)
    my_ver_u_funcs: list[tuple[tuple[str, int, int, str], str, NameHit]] = field(default_factory=list)
    my_ver_u_vals: list[tuple[tuple[str, int, int, str, str], str, NameHit]] = field(default_factory=list)
    my_u_groups: dict[str, NameHit] = field(default_factory=dict)
    my_u_funcs: dict[tuple[str, int, int, str], NameHit] = field(default_factory=dict)
    my_u_vals: dict[tuple[str, int, int, str, str], NameHit] = field(default_factory=dict)
    my_comments: dict[tuple[str, int, int, str], tuple[str, bool]] = field(default_factory=dict)
    my_ver_comments: list[tuple[tuple[str, int, int, str], str, str, bool]] = field(default_factory=list)

    # Community versioned TSV (`names/versioned/*.tsv`): verified vs unverified split so unverified never shadows official BMW
    ver_comm_groups: list[tuple[str, str, NameHit]] = field(default_factory=list)
    ver_comm_funcs: list[tuple[tuple[str, int, int, str], str, NameHit]] = field(default_factory=list)
    ver_comm_vals: list[tuple[tuple[str, int, int, str, str], str, NameHit]] = field(default_factory=list)
    ver_comm_u_groups: list[tuple[str, str, NameHit]] = field(default_factory=list)
    ver_comm_u_funcs: list[tuple[tuple[str, int, int, str], str, NameHit]] = field(default_factory=list)
    ver_comm_u_vals: list[tuple[tuple[str, int, int, str, str], str, NameHit]] = field(default_factory=list)
    ver_comm_comments: list[tuple[tuple[str, int, int, str], str, str]] = field(default_factory=list)

    # Community TSV (`names/*.tsv`, version-independent): verified vs unverified split
    comm_groups: dict[str, NameHit] = field(default_factory=dict)  # addr -> hit (verified)
    comm_funcs: dict[tuple[str, int, int, str], NameHit] = field(default_factory=dict)  # (addr, st, en, mk) -> hit (verified)
    comm_comments: dict[tuple[str, int, int, str], str] = field(default_factory=dict)
    comm_vals: dict[tuple[str, int, int, str, str], NameHit] = field(default_factory=dict)  # verified
    comm_u_groups: dict[str, NameHit] = field(default_factory=dict)  # unverified
    comm_u_funcs: dict[tuple[str, int, int, str], NameHit] = field(default_factory=dict)  # unverified
    comm_u_vals: dict[tuple[str, int, int, str, str], NameHit] = field(default_factory=dict)  # unverified

    # BMW official untrimmed (exact layout_hash + '*' fallback for groups, verified=True)
    bmw_groups: dict[tuple[str, str], str] = field(default_factory=dict)  # (addr, hash_or_star) -> name
    bmw_funcs: dict[tuple[str, str, int, int, str], str] = field(default_factory=dict)
    bmw_vals: dict[tuple[str, str, int, int, str, str], str] = field(default_factory=dict)
    # Field-only fallback from BMW official untrimmed (only when unambiguous across layouts; verified=False)
    bmw_field_funcs: dict[tuple[str, int, int, str], str] = field(default_factory=dict)
    bmw_field_vals: dict[tuple[str, int, int, str, str], str] = field(default_factory=dict)

    # Contributed CafdDefinition XML (verified=True)
    xml_groups: dict[str, NameHit] = field(default_factory=dict)
    xml_funcs: dict[tuple[str, int, int, str], NameHit] = field(default_factory=dict)
    xml_vals: dict[tuple[str, int, int, str, str], NameHit] = field(default_factory=dict)

    # Realigned E-Sys Plus transferred names (exact layout_hash ONLY, ALWAYS verified=False)
    tr_groups: dict[tuple[str, str], str] = field(default_factory=dict)
    tr_funcs: dict[tuple[str, str, int, int, str], str] = field(default_factory=dict)
    tr_vals: dict[tuple[str, str, int, int, str, str], str] = field(default_factory=dict)

    # Cheatsheet FDL names TSV (verified=True for known coordinates), live XML cheatsheets (verified=False) & legacy TSV
    # XML cheatsheet entries preserve (coord_key, cafd_version, NameHit/comment, source_file, incomplete) (P1-41).
    cs_funcs: dict[tuple[str, int, int, str], NameHit] = field(default_factory=dict)
    cs_vals: dict[tuple[str, int, int, str, str], NameHit] = field(default_factory=dict)
    cs_xml_funcs: list[tuple[tuple[str, int, int, str], str, NameHit, str, bool]] = field(default_factory=list)
    cs_xml_vals: list[tuple[tuple[str, int, int, str, str], str, NameHit, str, bool]] = field(default_factory=list)
    cs_xml_comments: list[tuple[tuple[str, int, int, str], str, str, str, bool]] = field(default_factory=list)
    legacy_groups: dict[str, NameHit] = field(default_factory=dict)
    legacy_funcs: dict[tuple[str, int, int, str], NameHit] = field(default_factory=dict)
    legacy_vals: dict[tuple[str, int, int, str, str], NameHit] = field(default_factory=dict)

    def has_any(self) -> bool:
        return bool(
            self.my_ver_v_groups
            or self.my_ver_v_funcs
            or self.my_ver_v_vals
            or self.my_v_groups
            or self.my_v_funcs
            or self.my_v_vals
            or self.my_ver_u_groups
            or self.my_ver_u_funcs
            or self.my_ver_u_vals
            or self.my_u_groups
            or self.my_u_funcs
            or self.my_u_vals
            or self.my_comments
            or self.my_ver_comments
            or self.ver_comm_groups
            or self.ver_comm_funcs
            or self.ver_comm_vals
            or self.ver_comm_u_groups
            or self.ver_comm_u_funcs
            or self.ver_comm_u_vals
            or self.ver_comm_comments
            or self.comm_groups
            or self.comm_funcs
            or self.comm_comments
            or self.comm_vals
            or self.comm_u_groups
            or self.comm_u_funcs
            or self.comm_u_vals
            or self.bmw_groups
            or self.bmw_funcs
            or self.bmw_vals
            or self.bmw_field_funcs
            or self.bmw_field_vals
            or self.xml_groups
            or self.xml_funcs
            or self.xml_vals
            or self.tr_groups
            or self.tr_funcs
            or self.tr_vals
            or self.cs_funcs
            or self.cs_vals
            or self.cs_xml_funcs
            or self.cs_xml_vals
            or self.cs_xml_comments
            or self.legacy_groups
            or self.legacy_funcs
            or self.legacy_vals
        )

    @staticmethod
    def _match_ver(items: list[tuple[Any, str, NameHit]], key: Any, caf_version: tuple[int, int, int] | None) -> NameHit | None:
        """Selects the most specific version-matched NameHit deterministically; refuses silent order-dependent picks on equal-specificity conflicts (P1-40)."""
        if caf_version is None:
            return None
        matches: list[tuple[int, str, NameHit]] = []
        for k, spec, hit in items:
            if k == key and version_matches_spec(caf_version, spec):
                matches.append((version_spec_span_size(spec), spec, hit))
        if not matches:
            return None
        min_span = min(m[0] for m in matches)
        narrowest = [m for m in matches if m[0] == min_span]
        unique_names = {m[2].name for m in narrowest}
        if len(unique_names) > 1:
            return None
        narrowest.sort(key=lambda m: (m[1], m[2].name, m[2].source, m[2].comment))
        return narrowest[0][2]

    @staticmethod
    def _resolve_cs_xml_items(
        items: list[tuple[Any, str, NameHit, str, bool]],
        key: Any,
        caf_version: tuple[int, int, int] | None,
    ) -> tuple[NameHit | None, list[dict[str, Any]]]:
        """Version- and completeness-aware XML cheatsheet resolver (P1-41).

        - Excludes `incomplete=True` entries from active resolution.
        - Filters by `caf_version` (exact/matching version preferred over unversioned).
        - Never auto-substitutes when version is unknown and version-pinned entries exist, or when
          multiple complete entries disagree on the name; instead returns deterministic candidates.
        """
        ver_exact: list[tuple[str, NameHit, str]] = []
        unversioned: list[tuple[str, NameHit, str]] = []
        other_ver: list[tuple[str, NameHit, str]] = []
        for k, item_ver, hit, src_file, is_inc in items:
            if k != key or is_inc:
                continue
            iv = (item_ver or "").strip()
            if not iv:
                unversioned.append((iv, hit, src_file))
            elif caf_version is not None and version_matches_spec(caf_version, iv):
                ver_exact.append((iv, hit, src_file))
            else:
                other_ver.append((iv, hit, src_file))

        def _fmt_cands(pool: list[tuple[str, NameHit, str]]) -> list[dict[str, Any]]:
            seen: set[tuple[str, str, str]] = set()
            out: list[dict[str, Any]] = []
            for iv, h, sf in sorted(pool, key=lambda x: (x[2], x[0], x[1].name)):
                sig = (sf, iv, h.name)
                if sig in seen:
                    continue
                seen.add(sig)
                out.append({
                    "name": h.name,
                    "source": h.source,
                    "source_file": sf,
                    "cafd_version": iv or None,
                    "verified": h.verified,
                    **({"comment": h.comment} if h.comment else {}),
                })
            return out

        if caf_version is None:
            if other_ver:
                return None, _fmt_cands(other_ver + unversioned)
            active = unversioned
        else:
            active = ver_exact if ver_exact else unversioned

        if not active:
            return None, []
        unique_names = {h.name for _, h, _ in active}
        if len(unique_names) == 1:
            active.sort(key=lambda x: (x[2], x[0], x[1].name, x[1].comment))
            return active[0][1], []
        return None, _fmt_cands(active)

    def _resolve_cs_xml_comment(
        self,
        fkey: tuple[str, int, int, str],
        caf_version: tuple[int, int, int] | None,
    ) -> str:
        ver_exact: list[tuple[str, str, str]] = []
        unversioned: list[tuple[str, str, str]] = []
        other_ver: list[tuple[str, str, str]] = []
        for k, item_ver, comm, src_file, is_inc in self.cs_xml_comments:
            if k != fkey or is_inc or not comm:
                continue
            iv = (item_ver or "").strip()
            if not iv:
                unversioned.append((iv, comm, src_file))
            elif caf_version is not None and version_matches_spec(caf_version, iv):
                ver_exact.append((iv, comm, src_file))
            else:
                other_ver.append((iv, comm, src_file))
        if caf_version is None:
            if other_ver:
                return ""
            active = unversioned
        else:
            active = ver_exact if ver_exact else unversioned
        if not active:
            return ""
        unique_comms = {c for _, c, _ in active}
        if len(unique_comms) == 1:
            return active[0][1]
        return ""

    def get_cs_xml_candidates(
        self,
        addr: str,
        start: int,
        end: int,
        mask_bin: str,
        caf_version: tuple[int, int, int] | None = None,
    ) -> list[dict[str, Any]]:
        """Returns deterministic XML cheatsheet candidates when a function has unresolved/ambiguous XML hints (P1-41)."""
        a = norm_did_addr(addr)
        mk = norm_mask_bin(mask_bin)
        fkey = (a, int(start), int(end), mk)
        hit, cands = self._resolve_cs_xml_items(self.cs_xml_funcs, fkey, caf_version)
        return [] if hit is not None else cands

    def get_cs_xml_value_candidates(
        self,
        addr: str,
        start: int,
        end: int,
        mask_bin: str,
        value_hex: str,
        caf_version: tuple[int, int, int] | None = None,
    ) -> list[dict[str, Any]]:
        """Returns deterministic XML cheatsheet option candidates when an option has unresolved/ambiguous XML hints (P1-41)."""
        a = norm_did_addr(addr)
        mk = norm_mask_bin(mask_bin)
        vh = norm_value_hex(value_hex)
        if not vh:
            return []
        vkey = (a, int(start), int(end), mk, vh)
        hit, cands = self._resolve_cs_xml_items(self.cs_xml_vals, vkey, caf_version)
        return [] if hit is not None else cands

    def _lookup_comment(self, fkey: tuple[str, int, int, str], caf_version: tuple[int, int, int] | None) -> tuple[str, str, bool]:
        if caf_version is not None:
            my_c_matches = [
                (version_spec_span_size(spec), spec, comm, ver_flag)
                for k, spec, comm, ver_flag in self.my_ver_comments
                if k == fkey and version_matches_spec(caf_version, spec)
            ]
            if my_c_matches:
                min_sp = min(m[0] for m in my_c_matches)
                narrow = [m for m in my_c_matches if m[0] == min_sp]
                if len({m[2] for m in narrow}) == 1:
                    narrow.sort(key=lambda m: (m[1], m[2]))
                    _, _, comm, ver_flag = narrow[0]
                    return comm, ("local_verified" if ver_flag else "local_re_hypothesis"), ver_flag
        if fkey in self.my_comments:
            comm, ver_flag = self.my_comments[fkey]
            return comm, ("local_verified" if ver_flag else "local_re_hypothesis"), ver_flag
        if caf_version is not None:
            vc_matches = [
                (version_spec_span_size(spec), spec, comm)
                for k, spec, comm in self.ver_comm_comments
                if k == fkey and version_matches_spec(caf_version, spec)
            ]
            if vc_matches:
                min_sp = min(m[0] for m in vc_matches)
                vc_narrow = [m for m in vc_matches if m[0] == min_sp]
                if len({m[2] for m in vc_narrow}) == 1:
                    vc_narrow.sort(key=lambda m: (m[1], m[2]))
                    comm = vc_narrow[0][2]
                    return comm, "community_versioned", not _is_unverified_comment(comm)
        if fkey in self.comm_comments:
            comm_c = self.comm_comments[fkey]
            return comm_c, "community_comment", not _is_unverified_comment(comm_c)
        xml_comm = self._resolve_cs_xml_comment(fkey, caf_version)
        if xml_comm:
            return xml_comm, "cheatsheet_xml", False
        return "", "", False

    def _resolve_official_tier(
        self,
        key: Any,
        lhash_key: Any | None,
        *,
        ver_comm: list[tuple[Any, str, NameHit]],
        comm: dict[Any, NameHit],
        bmw: dict[Any, str],
        xml: dict[Any, NameHit],
        caf_version: tuple[int, int, int] | None,
        bmw_fallback_key: Any | None = None,
    ) -> NameHit | None:
        vh = self._match_ver(ver_comm, key, caf_version)
        if vh and vh.verified:
            return vh
        if key in comm and comm[key].verified:
            return comm[key]
        if lhash_key is not None and lhash_key in bmw:
            return NameHit(bmw[lhash_key], "bmw_untrimmed", True)
        if bmw_fallback_key is not None and bmw_fallback_key in bmw:
            return NameHit(bmw[bmw_fallback_key], "bmw_untrimmed", True)
        if key in xml and xml[key].verified:
            return xml[key]
        return None

    def _resolve_tiered(
        self,
        key: Any,
        lhash_key: Any | None,
        *,
        my_ver_v: list[tuple[Any, str, NameHit]],
        my_v: dict[Any, NameHit],
        ver_comm: list[tuple[Any, str, NameHit]],
        comm: dict[Any, NameHit],
        bmw: dict[Any, str],
        xml: dict[Any, NameHit],
        my_ver_u: list[tuple[Any, str, NameHit]],
        my_u: dict[Any, NameHit],
        ver_comm_u: list[tuple[Any, str, NameHit]],
        comm_u: dict[Any, NameHit],
        tr: dict[Any, str],
        legacy: dict[Any, NameHit],
        caf_version: tuple[int, int, int] | None,
        cs: dict[Any, NameHit] | None = None,
        cs_xml: list[tuple[Any, str, NameHit, str, bool]] | None = None,
        bmw_field: dict[Any, str] | None = None,
        bmw_fallback_key: Any | None = None,
        tr_fallback_key: Any | None = None,
    ) -> NameHit | None:
        """Single Source of Truth priority ladder: all verified=True sources strictly precede unverified=False sources."""
        hit = self._match_ver(my_ver_v, key, caf_version)
        if hit:
            return hit
        if key in my_v:
            return my_v[key]
        hit = self._match_ver(ver_comm, key, caf_version)
        if hit:
            return hit
        if key in comm:
            return comm[key]
        if lhash_key is not None and lhash_key in bmw:
            return NameHit(bmw[lhash_key], "bmw_untrimmed", True)
        if bmw_fallback_key is not None and bmw_fallback_key in bmw:
            return NameHit(bmw[bmw_fallback_key], "bmw_untrimmed", True)
        if key in xml:
            return xml[key]
        if cs is not None and key in cs and cs[key].verified:
            return cs[key]
        # All verified=True sources checked strictly above; below are unverified=False sources
        hit = self._match_ver(my_ver_u, key, caf_version)
        if hit:
            return hit
        if key in my_u:
            return my_u[key]
        hit = self._match_ver(ver_comm_u, key, caf_version)
        if hit:
            return hit
        if key in comm_u:
            return comm_u[key]
        if lhash_key is not None and lhash_key in tr:
            return NameHit(tr[lhash_key], "transferred", False)
        if tr_fallback_key is not None and tr_fallback_key in tr:
            return NameHit(tr[tr_fallback_key], "transferred", False)
        if cs is not None and key in cs:
            return cs[key]
        if cs_xml is not None:
            xml_hit, _ = self._resolve_cs_xml_items(cs_xml, key, caf_version)
            if xml_hit is not None:
                return xml_hit
        if bmw_field is not None and key in bmw_field:
            return NameHit(bmw_field[key], "bmw_field_match", False)
        if key in legacy:
            return legacy[key]
        return None

    def resolve_official_verified(
        self,
        addr: str,
        lhash: str,
        start: int | None,
        end: int | None,
        mask_bin: str,
        value_hex: str,
        caf_version: tuple[int, int, int] | None = None,
        versions_spec: str = "",
    ) -> NameHit | None:
        """Checks whether an official/verified non-local source already names this exact group/function/value."""
        a = norm_did_addr(addr)
        # When versions_spec is explicitly given, version overlap is checked strictly via version_specs_overlap below;
        # do NOT also match ver_comm_* against an unrelated caf_version from caf_id!
        eff_caf_ver = None if (versions_spec or "").strip() else caf_version
        if start is None:
            hit = self._resolve_official_tier(
                a,
                (a, lhash) if lhash else None,
                ver_comm=self.ver_comm_groups,
                comm=self.comm_groups,
                bmw=self.bmw_groups,
                xml=self.xml_groups,
                caf_version=eff_caf_ver,
                bmw_fallback_key=(a, "*"),
            )
            if hit is not None:
                return hit
            for vk, vspec, vhit in self.ver_comm_groups:
                if vk == a and (not versions_spec or version_specs_overlap(versions_spec, vspec)):
                    return vhit
            if not lhash:
                for bgk, bname in self.bmw_groups.items():
                    if bgk[0] == a:
                        return NameHit(bname, "bmw_untrimmed", True)
            return None

        st = int(start)
        en = int(end if end is not None else start)
        mk = norm_mask_bin(mask_bin)
        vh_norm = norm_value_hex(value_hex)
        if not vh_norm:
            fkey = (a, st, en, mk)
            hit = self._resolve_official_tier(
                fkey,
                (a, lhash, st, en, mk) if lhash else None,
                ver_comm=self.ver_comm_funcs,
                comm=self.comm_funcs,
                bmw=self.bmw_funcs,
                xml=self.xml_funcs,
                caf_version=eff_caf_ver,
            )
            if hit is not None:
                return hit
            for vfk, vspec, vhit in self.ver_comm_funcs:
                if vfk == fkey and (not versions_spec or version_specs_overlap(versions_spec, vspec)):
                    return vhit
            if not lhash:
                for bfk, bname in self.bmw_funcs.items():
                    if bfk[0] == a and bfk[2] == st and bfk[3] == en and bfk[4] == mk:
                        return NameHit(bname, "bmw_untrimmed", True)
            return None

        vkey = (a, st, en, mk, vh_norm)
        hit = self._resolve_official_tier(
            vkey,
            (a, lhash, st, en, mk, vh_norm) if lhash else None,
            ver_comm=self.ver_comm_vals,
            comm=self.comm_vals,
            bmw=self.bmw_vals,
            xml=self.xml_vals,
            caf_version=eff_caf_ver,
        )
        if hit is not None:
            return hit
        for vvk, vspec, vhit in self.ver_comm_vals:
            if vvk == vkey and (not versions_spec or version_specs_overlap(versions_spec, vspec)):
                return vhit
        if not lhash:
            for bvk, bname in self.bmw_vals.items():
                if bvk[0] == a and bvk[2] == st and bvk[3] == en and bvk[4] == mk and bvk[5] == vh_norm:
                    return NameHit(bname, "bmw_untrimmed", True)
        return None

    def resolve_group(self, addr: str, lhash: str, caf_version: tuple[int, int, int] | None = None) -> NameHit | None:
        a = norm_did_addr(addr)
        return self._resolve_tiered(
            a,
            (a, lhash) if lhash else None,
            my_ver_v=self.my_ver_v_groups,
            my_v=self.my_v_groups,
            ver_comm=self.ver_comm_groups,
            comm=self.comm_groups,
            bmw=self.bmw_groups,
            xml=self.xml_groups,
            my_ver_u=self.my_ver_u_groups,
            my_u=self.my_u_groups,
            ver_comm_u=self.ver_comm_u_groups,
            comm_u=self.comm_u_groups,
            tr=self.tr_groups,
            legacy=self.legacy_groups,
            caf_version=caf_version,
            bmw_fallback_key=(a, "*"),
            tr_fallback_key=(a, "*"),
        )

    def resolve_function(
        self,
        addr: str,
        lhash: str,
        start: int,
        end: int,
        mask_bin: str,
        caf_version: tuple[int, int, int] | None = None,
    ) -> NameHit | None:
        a = norm_did_addr(addr)
        mk = norm_mask_bin(mask_bin)
        st, en = int(start), int(end)
        fkey = (a, st, en, mk)
        comment, comm_src, comm_ver = self._lookup_comment(fkey, caf_version)
        hit = self._resolve_tiered(
            fkey,
            (a, lhash, st, en, mk) if lhash else None,
            my_ver_v=self.my_ver_v_funcs,
            my_v=self.my_v_funcs,
            ver_comm=self.ver_comm_funcs,
            comm=self.comm_funcs,
            bmw=self.bmw_funcs,
            xml=self.xml_funcs,
            my_ver_u=self.my_ver_u_funcs,
            my_u=self.my_u_funcs,
            ver_comm_u=self.ver_comm_u_funcs,
            comm_u=self.comm_u_funcs,
            tr=self.tr_funcs,
            legacy=self.legacy_funcs,
            caf_version=caf_version,
            cs=self.cs_funcs,
            cs_xml=self.cs_xml_funcs,
            bmw_field=self.bmw_field_funcs,
        )
        if hit is not None:
            return NameHit(hit.name, hit.source, hit.verified, hit.comment or comment)
        if comment:
            return NameHit("", comm_src or "community_comment", comm_ver, comment)
        return None

    def resolve_value(
        self,
        addr: str,
        lhash: str,
        start: int,
        end: int,
        mask_bin: str,
        value_hex: str,
        caf_version: tuple[int, int, int] | None = None,
    ) -> NameHit | None:
        a = norm_did_addr(addr)
        mk = norm_mask_bin(mask_bin)
        vh = norm_value_hex(value_hex)
        if not vh:
            return None
        st, en = int(start), int(end)
        return self._resolve_tiered(
            (a, st, en, mk, vh),
            (a, lhash, st, en, mk, vh) if lhash else None,
            my_ver_v=self.my_ver_v_vals,
            my_v=self.my_v_vals,
            ver_comm=self.ver_comm_vals,
            comm=self.comm_vals,
            bmw=self.bmw_vals,
            xml=self.xml_vals,
            my_ver_u=self.my_ver_u_vals,
            my_u=self.my_u_vals,
            ver_comm_u=self.ver_comm_u_vals,
            comm_u=self.comm_u_vals,
            tr=self.tr_vals,
            legacy=self.legacy_vals,
            caf_version=caf_version,
            cs=self.cs_vals,
            cs_xml=self.cs_xml_vals,
            bmw_field=self.bmw_field_vals,
        )

    def all_value_names_for_function(
        self,
        addr: str,
        lhash: str,
        start: int,
        end: int,
        mask_bin: str,
        caf_version: tuple[int, int, int] | None = None,
    ) -> dict[str, NameHit]:
        """Returns `{value_hex: NameHit}` for every known option value of a function (highest priority wins)."""
        a = norm_did_addr(addr)
        mk = norm_mask_bin(mask_bin)
        st, en = int(start), int(end)
        out: dict[str, NameHit] = {}

        def _put(vh: str, hit: NameHit) -> None:
            if vh and vh not in out:
                out[vh] = hit

        def _put_ver_list(items: list[tuple[tuple[str, int, int, str, str], str, NameHit]]) -> None:
            if caf_version is None:
                return
            by_vh: dict[str, list[tuple[tuple[str, int, int, str, str], str, NameHit]]] = {}
            for item in items:
                (ia, ist, ien, imk, vh), _spec, _hit = item
                if ia == a and ist == st and ien == en and imk == mk:
                    by_vh.setdefault(vh, []).append(item)
            for vh, sub in by_vh.items():
                if vh in out:
                    continue
                matched = self._match_ver(sub, (a, st, en, mk, vh), caf_version)
                if matched is not None:
                    _put(vh, matched)

        _put_ver_list(self.my_ver_v_vals)
        for (ma, mst, men, mmk, vh), hit in self.my_v_vals.items():
            if ma == a and mst == st and men == en and mmk == mk:
                _put(vh, hit)
        _put_ver_list(self.ver_comm_vals)
        for (ca, cst, cen, cmk, vh), hit in self.comm_vals.items():
            if ca == a and cst == st and cen == en and cmk == mk:
                _put(vh, hit)
        if lhash:
            for (ba, bh, bst, ben, bmk, vh), nm in self.bmw_vals.items():
                if ba == a and bh == lhash and bst == st and ben == en and bmk == mk:
                    _put(vh, NameHit(nm, "bmw_untrimmed", True))
        for (xa, xst, xen, xmk, vh), hit in self.xml_vals.items():
            if xa == a and xst == st and xen == en and xmk == mk:
                _put(vh, hit)
        for (sa, sst, sen, smk, vh), hit in self.cs_vals.items():
            if sa == a and sst == st and sen == en and smk == mk and hit.verified:
                _put(vh, hit)
        _put_ver_list(self.my_ver_u_vals)
        for (ma, mst, men, mmk, vh), hit in self.my_u_vals.items():
            if ma == a and mst == st and men == en and mmk == mk:
                _put(vh, hit)
        _put_ver_list(self.ver_comm_u_vals)
        for (ca, cst, cen, cmk, vh), hit in self.comm_u_vals.items():
            if ca == a and cst == st and cen == en and cmk == mk:
                _put(vh, hit)
        if lhash:
            for (ta, th, tst, ten, tmk, vh), nm in self.tr_vals.items():
                if ta == a and th == lhash and tst == st and ten == en and tmk == mk:
                    _put(vh, NameHit(nm, "transferred", False))
        for (sa, sst, sen, smk, vh), hit in self.cs_vals.items():
            if sa == a and sst == st and sen == en and smk == mk:
                _put(vh, hit)
        xml_vhs = sorted({
            vh
            for (za, zst, zen, zmk, vh), _iv, _h, _sf, is_inc in self.cs_xml_vals
            if za == a and zst == st and zen == en and zmk == mk and not is_inc
        })
        for vh in xml_vhs:
            if vh in out:
                continue
            xml_hit, _ = self._resolve_cs_xml_items(self.cs_xml_vals, (a, st, en, mk, vh), caf_version)
            if xml_hit is not None:
                _put(vh, xml_hit)
        for (fa, fst, fen, fmk, vh), nm in self.bmw_field_vals.items():
            if fa == a and fst == st and fen == en and fmk == mk:
                _put(vh, NameHit(nm, "bmw_field_match", False))
        for (la, lst, len_, lmk, vh), hit in self.legacy_vals.items():
            if la == a and lst == st and len_ == en and lmk == mk:
                _put(vh, hit)
        return out

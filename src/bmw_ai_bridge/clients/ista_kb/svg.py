from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from ...file_io import atomic_write_text, xml_local_tag
from .xml_decode import _tag_text, _unique_doc_slug

_BUS_PATTERN = re.compile(
    r"\b(?:FLEXRAY|K[_-]?CAN\d*|PT[_-]?CAN\d*|D[_-]?CAN\d*|FA[_-]?CAN\d*|"
    r"S[_-]?CAN\d*|B[_-]?CAN\d*|BODY[_-]?CAN\d*|A[_-]?CAN\d*|F[_-]?CAN\d*|"
    r"LIN\d*|ENET|ETHERNET|MOST\d*|ETH\d*)\b",
    re.IGNORECASE,
)


def _svg_local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower() if "}" in tag else tag.lower()


def _svg_is_hidden(el: ET.Element) -> bool:
    if _svg_local_tag(el.tag) == "defs":
        return True
    disp = (el.attrib.get("display") or "").strip().lower()
    if disp == "none":
        return True
    vis = (el.attrib.get("visibility") or "").strip().lower()
    if vis in ("hidden", "collapse"):
        return True
    st = re.sub(r"\s+", "", (el.attrib.get("style") or "").lower())
    return ("display:none" in st) or ("visibility:hidden" in st) or ("visibility:collapse" in st)


def _parse_svg_coord(raw_c: str) -> float:
    tok_c = raw_c.strip().split()[0]
    m_num = re.match(r"^([+-]?(?:\d+(?:\.\d*)?|\.\d+))(?:px|pt|em|rem|%)?$", tok_c, re.IGNORECASE)
    if not m_num:
        raise ValueError(f"Invalid SVG coordinate: {raw_c!r}")
    return float(m_num.group(1))


def _extract_elem_href(el: ET.Element) -> str:
    for ak, av in el.attrib.items():
        ak_l = ak.rsplit("}", 1)[-1].lower()
        if ak_l == "href" and av and av.strip():
            return av.strip()
    return ""


def inspect_svg_xml(
    xml_text: str,
    *,
    doc_id: str,
    source_db: str,
    exports_dir: Path,
    highlight_ids: list[str] | None = None,
    export_highlighted: bool = True,
) -> dict[str, Any]:
    """Parses a BMW SVG wiring diagram DOM, classifies control units/fuses/connectors/splices/buses, and optionally injects highlight boxes."""
    try:
        parsed_root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        return {"ok": False, "error": f"Document '{doc_id}' is truncated or malformed SVG XML: {exc}"}
    root_ns_svg = parsed_root.tag[1:].split("}", 1)[0] if parsed_root.tag.startswith("{") and "}" in parsed_root.tag else ""
    root_local_svg = parsed_root.tag.rsplit("}", 1)[-1].lower() if "}" in parsed_root.tag else parsed_root.tag.lower()
    if root_local_svg != "svg" or (root_ns_svg and root_ns_svg != "http://www.w3.org/2000/svg"):
        return {"ok": False, "error": f"Document '{doc_id}' root element is <{parsed_root.tag}>, not an SVG wiring diagram."}

    title = _tag_text(xml_text[:4000], "title")

    # Collect visible <text> class buckets and hrefs directly from parsed DOM so display:none layers (#278),
    # spaces around '=' (#279), and data-class / hyphenated class names like 'fuse-disabled' (#280) are handled accurately!
    class_buckets: dict[str, list[str]] = {
        "spnumber": [],
        "spcode": [],
        "sptitle": [],
        "cunit": [],
        "fuse": [],
        "connect": [],
        "splice": [],
    }
    class_seen: dict[str, set[str]] = {k: set() for k in class_buckets}
    links: list[str] = []
    seen_links: set[str] = set()
    all_text_nodes: list[str] = []

    def _collect_visible(el: ET.Element) -> None:
        if _svg_is_hidden(el):
            return
        for ak, av in el.attrib.items():
            ak_l = ak.rsplit("}", 1)[-1].lower()
            if ak_l == "href" and av and av.strip():
                hv = av.strip()
                if hv not in seen_links:
                    seen_links.add(hv)
                    links.append(hv)
        if _svg_local_tag(el.tag) == "text":
            txt = re.sub(r"\s+", " ", "".join(el.itertext())).strip()
            if txt:
                all_text_nodes.append(txt)
                cls_tokens = {tok.lower() for tok in (el.attrib.get("class") or "").split() if tok}
                for bk in class_buckets:
                    if bk in cls_tokens and txt not in class_seen[bk]:
                        class_seen[bk].add(txt)
                        class_buckets[bk].append(txt)
        for child in el:
            _collect_visible(child)

    _collect_visible(parsed_root)

    spnumber_vals = class_buckets["spnumber"]
    spcode_vals = class_buckets["spcode"]
    sptitle_vals = class_buckets["sptitle"]
    spnumber = spnumber_vals[0] if spnumber_vals else ""
    spcode = spcode_vals[0] if spcode_vals else ""
    sptitle = sptitle_vals[0] if sptitle_vals else ""

    cunit_raw = class_buckets["cunit"]
    fuse_raw = class_buckets["fuse"]
    connect_raw = class_buckets["connect"]
    splice_raw = class_buckets["splice"]

    # Classify BMW designators cleanly across both explicit CSS classes and <a xlink:href> labels
    # Deduplicate case-insensitively (#454), keep X*V splices out of connectors (#452), and reject non-BMW '#detail*1' (#453)
    control_units_set: set[str] = set()
    fuses_set: set[str] = {t.strip().upper() for t in fuse_raw if t.strip()}
    connectors_set: set[str] = set()
    splices_set: set[str] = {t.strip().upper() for t in splice_raw if t.strip()}
    for t_raw in connect_raw:
        tu = t_raw.strip().upper()
        if not tu:
            continue
        if re.match(r"^X\d+\*?\d*V$", tu):
            splices_set.add(tu)
        else:
            connectors_set.add(tu)

    for tok in cunit_raw + links:
        t = tok.strip().upper()
        if not t or t.startswith("#"):
            continue
        if re.match(r"^F\d+[A-Z0-9]*$", t):
            fuses_set.add(t)
        elif re.match(r"^[A-Z]\d+\*[0-9A-Z]+$", t) or re.match(r"^X\d+[A-Z0-9]*$", t):
            if re.match(r"^X\d+\*?\d*V$", t):
                splices_set.add(t)
            else:
                connectors_set.add(t)
        elif re.match(r"^Z\d+[A-Z0-9]*$", t):
            control_units_set.add(t)
        elif re.match(r"^[A-Z]\d+[A-Z]?$", t):
            control_units_set.add(t)
        elif tok in cunit_raw and not t.isdigit():
            control_units_set.add(t)

    # Also scan visible plain text nodes for connector designators like A258*1B / X258*1B and bus names
    # (keeping splices X*V strictly in splices_set, never duplicating into connectors_set, #87)
    all_text_joined = " ".join(all_text_nodes)
    for m_conn in re.finditer(r"\b([A-Z]\d+\*[0-9A-Za-z]+)\b", all_text_joined):
        c_tok = m_conn.group(1).upper()
        if re.match(r"^X\d+\*?\d*V$", c_tok, re.IGNORECASE) or c_tok in splices_set:
            splices_set.add(c_tok)
        else:
            connectors_set.add(c_tok)

    buses = sorted({m.group(0).upper().replace("-", "_") for m in _BUS_PATTERN.finditer(all_text_joined)})

    matched_highlights: list[str] = []
    highlighted_svg_path = ""
    exported_svg_path = ""
    highlight_warning = ""

    raw_hl = [highlight_ids] if isinstance(highlight_ids, str) else list(highlight_ids or [])
    req_ids = [str(h).strip() for h in raw_hl if str(h or "").strip()]

    if not req_ids and export_highlighted:
        safe_id = _unique_doc_slug(doc_id, source_db=source_db)
        out_p = exports_dir / f"ista_svg_raw_{safe_id}.svg"
        atomic_write_text(out_p, xml_text, encoding="utf-8")
        exported_svg_path = str(out_p)

    if req_ids:
        req_upper = [h.upper() for h in req_ids]

        def _matches_target(candidate: str) -> str | None:
            cand_u = candidate.strip().upper()
            if not cand_u:
                return None
            for raw_h, h_u in zip(req_ids, req_upper):
                if cand_u == h_u or cand_u.startswith(h_u + "*"):
                    return raw_h
                # Token-boundary match so "F54" matches "F54 15A" but NEVER "F540"
                if len(h_u) >= 3 and re.search(rf"(?<![A-Z0-9]){re.escape(h_u)}(?![A-Z0-9])", cand_u):
                    return raw_h
            return None

        matched_set: set[str] = set()
        try:
            ET.register_namespace("", "http://www.w3.org/2000/svg")
            ET.register_namespace("xlink", "http://www.w3.org/1999/xlink")
            root_el = ET.fromstring(xml_text)
            svg_ns = root_el.tag.split("}")[0][1:] if root_el.tag.startswith("{") else ""
            rect_tag = f"{{{svg_ns}}}rect" if svg_ns else "rect"
            style_tag = f"{{{svg_ns}}}style" if svg_ns else "style"

            insertions: list[tuple[ET.Element, int, ET.Element]] = []

            def _walk(parent_el: ET.Element, inherited_href: str = "") -> None:
                if _svg_is_hidden(parent_el):
                    return
                cur_href = _extract_elem_href(parent_el) or inherited_href
                for idx_c, child in enumerate(list(parent_el)):
                    if _svg_is_hidden(child):
                        continue
                    if xml_local_tag(child.tag) == "text":
                        inner_plain = re.sub(r"\s+", " ", "".join(child.itertext())).strip()
                        hit = _matches_target(inner_plain)
                        matched_via_href = False
                        if not hit and cur_href:
                            hit = _matches_target(cur_href)
                            matched_via_href = bool(hit)
                        if not hit:
                            for desc in child.iter():
                                for ak, av in desc.attrib.items():
                                    ak_l = ak.rsplit("}", 1)[-1].lower()
                                    if ak_l == "href":
                                        hit = _matches_target(av)
                                        if hit:
                                            matched_via_href = True
                                            break
                                if hit:
                                    break
                        if hit:
                            matched_set.add(hit if matched_via_href else (inner_plain or hit))
                            prev_cls = (child.attrib.get("class") or "").strip()
                            child.attrib["class"] = f"{prev_cls} bmw-ai-hl".strip()
                            x_raw = child.attrib.get("x")
                            y_raw = child.attrib.get("y")
                            if x_raw is not None and y_raw is not None:
                                try:
                                    x_val = _parse_svg_coord(x_raw)
                                    y_val = _parse_svg_coord(y_raw)
                                    w_est = max(24.0, len(inner_plain) * 5.2 + 8.0)
                                    rect_attrs: dict[str, str] = {
                                        "class": "bmw-ai-hl-box",
                                        "x": f"{x_val - 4:.1f}",
                                        "y": f"{y_val - 10:.1f}",
                                        "width": f"{w_est:.1f}",
                                        "height": "14",
                                        "rx": "2",
                                        "ry": "2",
                                    }
                                    if child.attrib.get("transform"):
                                        rect_attrs["transform"] = child.attrib["transform"]
                                    rect_el = ET.Element(rect_tag, rect_attrs)
                                    insertions.append((parent_el, idx_c, rect_el))
                                except (ValueError, IndexError):
                                    pass
                    else:
                        _walk(child, cur_href)

            _walk(root_el)
            # Insert highlight <rect> right before its <text> in the same parent <g> (preserving parent transforms!)
            for parent_el, idx_c, rect_el in reversed(insertions):
                parent_el.insert(idx_c, rect_el)

            matched_highlights = sorted(matched_set)

            if export_highlighted:
                style_el = ET.Element(style_tag, {"type": "text/css", "id": "bmw-ai-hl-style"})
                style_el.text = (
                    ".bmw-ai-hl, .bmw-ai-hl a, .bmw-ai-hl tspan "
                    "{ fill: #d90429 !important; font-weight: bold !important; stroke: #ffd60a; stroke-width: 0.35px; paint-order: stroke; } "
                    ".bmw-ai-hl-box "
                    "{ fill: #fff3b0; fill-opacity: 0.28; stroke: #d90429; stroke-width: 1.8px; pointer-events: none; }"
                )
                root_el.insert(0, style_el)
                hl_svg = ET.tostring(root_el, encoding="unicode")
                safe_id = _unique_doc_slug(doc_id, source_db=source_db)
                hl_hash = hashlib.sha256(",".join(sorted(req_upper)).encode("utf-8")).hexdigest()[:8]
                out_p = exports_dir / f"ista_svg_hl_{safe_id}_{hl_hash}.svg"
                atomic_write_text(out_p, hl_svg, encoding="utf-8")
                highlighted_svg_path = str(out_p)
        except ET.ParseError as exc:
            highlight_warning = f"SVG XML could not be parsed for DOM highlighting: {exc}"

    out_svg: dict[str, Any] = {
        "ok": True,
        "doc_id": doc_id,
        "source_db": source_db,
        "title": title or sptitle,
        "spcode": spcode,
        "spnumber": spnumber,
        "sptitle": sptitle,
        "control_units": sorted(control_units_set),
        "fuses": sorted(fuses_set),
        "connectors": sorted(connectors_set),
        "splices": sorted(splices_set),
        "buses": buses,
        "links": links,
        "matched_highlights": matched_highlights,
        "highlighted_svg_path": highlighted_svg_path,
        "exported_svg_path": exported_svg_path or highlighted_svg_path,
    }
    if highlight_warning:
        out_svg["highlight_warning"] = highlight_warning
    return out_svg

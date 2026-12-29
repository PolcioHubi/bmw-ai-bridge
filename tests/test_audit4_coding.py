"""Regression contracts for readback, FDL selectors, topology and TAL target scope."""

from __future__ import annotations

import hashlib
import xml.etree.ElementTree as ET
from itertools import permutations
from unittest.mock import Mock

import pytest

from bmw_ai_bridge.cheatsheets.conflict_merger import detect_and_merge_patch_conflicts
from bmw_ai_bridge.clients.esys.tal_filter import build_tal_filter_xml
from bmw_ai_bridge.safety.validators import validate_svt_xml_restore_content
from bmw_ai_bridge.server_helpers.cafd_tool_helpers import _paginate_and_filter_caf_datagroups
from bmw_ai_bridge.server_helpers.coding_readback import _check_vo_ncd_integrity, _compare_ncd_pair
from bmw_ai_bridge.server_helpers.coding_validation import (
    filter_tal_lines,
    parse_tal_lines,
    resolve_coding_backup_cafds,
)
from bmw_ai_bridge.server_helpers.svt_fa import _extract_ecus_from_tal
from bmw_ai_bridge.tools.context import _annotate_diff_equality_metadata, _annotate_ncd_vin_binding_status


@pytest.mark.parametrize("changed", [True, False])
def test_readback_matched_bytes_do_not_override_the_approved_digest(tmp_path, changed):
    approved = b"synthetic-original"
    digest = hashlib.sha256(approved).hexdigest()
    reference, returned = tmp_path / "staged.ncd", tmp_path / "returned.ncd"
    reference.write_bytes(b"synthetic-changed" if changed else approved)
    returned.write_bytes(reference.read_bytes())
    java = Mock()
    result = _compare_ncd_pair(
        esys_java=java, ocm=None, cafd_id="000017be", full_sgbmid="000017be.062_010_112",
        expected_path=reference, readback_path=returned, expected_sha_hint=digest,
    )
    if changed:
        assert result["status"] in {"error", "evidence_missing"}
    else:
        assert result["status"] == "match"
        assert result["expected_sha256"] == digest
    java.call.assert_not_called()


@pytest.mark.parametrize("signature,expected", [
    ("missing", "unverified"), (None, "unverified"), ("true", "unverified"),
    (False, "invalid"), (True, "verified"),
])
def test_vo_signature_confirmation_is_independent_of_caf_and_fp(tmp_path, signature, expected):
    java = Mock()
    payload = {
        "ok": True, "verified_against_caf_and_fp": True, "integrity_status": "verified",
        "factory_reference_ok": True, "ncd_valid_flag": True,
    }
    if signature != "missing":
        payload["signature_verified"] = signature
    java.call.return_value = payload
    status, _, details = _check_vo_ncd_integrity(
        esys_java=java, eff_fa_path="fa.xml", full_sgbmid="000017be.062_010_112", readback_path=tmp_path / "read.ncd",
    )
    assert status == expected
    assert details["verified_against_caf_and_fp"] is True


@pytest.mark.parametrize("invalid", [{"valid": False, "vin_bound": True}, {"valid": True}, {}, {"valid": True, "vin_bound": False}])
def test_ncd_generation_success_cannot_authorize_incomplete_or_invalid_items(invalid):
    good = {"valid": True, "vin_bound": True, "cps_updated": True}
    for items in permutations((good, invalid)):
        result = {"ok": True, "ncds": [dict(item) for item in items]}
        _annotate_ncd_vin_binding_status(result, requested_vin="WBA00000XAA000001")
        assert result["ok"] is True
        assert result["approved_for_vehicle_write"] is False
        assert result["draft_only"] is True


@pytest.mark.parametrize("configured,changes,expected", [(0, 0, None), (1, 0, True), (1, 1, False)])
def test_equality_requires_config_comparison_evidence_across_pages(configured, changes, expected):
    for page in [[], [{"name": "METADATA"}]]:
        result = {
            "ok": True, "comparison_evidence": True, "compared_functions": 2,
            "compared_config_functions": configured, "functional_diffs_count": changes,
            "diffs": page, "bytes_equal": False,
        }
        _annotate_diff_equality_metadata(result)
        assert result["raw_bytes_equal"] is False
        assert result["semantic_equal"] is expected


@pytest.mark.parametrize("same_value", [True, False])
def test_symbolic_functions_with_same_name_and_distinct_indices_are_independent(same_value):
    first = {"did_hex": "3000", "function_name": "FLAG", "function_index": 1, "value_hex": "01"}
    second = dict(first, function_index=2, value_hex="01" if same_value else "00")
    for pair in permutations((first, second)):
        merged, conflicts = detect_and_merge_patch_conflicts(list(pair))
        assert not conflicts
        assert merged == list(pair)
    merged, conflicts = detect_and_merge_patch_conflicts([first, dict(first)])
    assert not conflicts and merged == [first]


def test_uint8_outside_coding23_mask_never_disappears_as_a_duplicate():
    base = {
        "did_hex": "3000", "coding_schema": "coding23", "ncd_data_type": "uint8",
        "start": 2, "end": 2, "mask_hex": "80", "value_hex": "00",
    }
    for pair in permutations((base, dict(base, value_hex="01"))):
        try:
            merged, conflicts = detect_and_merge_patch_conflicts(list(pair))
        except ValueError as exc:
            assert "mask" in str(exc).lower()
        else:
            assert conflicts or len(merged) == 2, "invalid value was merged into a valid patch"
    for patch in (base, dict(base, ncd_data_type="boolean", value_hex="01")):
        merged, conflicts = detect_and_merge_patch_conflicts([patch, dict(patch)])
        assert not conflicts and merged == [patch]


@pytest.mark.parametrize("cap", [1, 2, 0])
def test_caf_preview_preserves_matching_options_across_cutoff_without_mutating_source(cap):
    for order in permutations(("other", "match-A", "match-B")):
        options = [{"name": name} for name in order]
        function = {"name": "FLAG", "options": options}
        response = {"ok": True, "datagroups": [{"functions": [function]}]}
        _paginate_and_filter_caf_datagroups(
            response, query="match", summary_only=False, offset=0, limit=1, max_options_per_fn=cap, include_series_rules=False,
        )
        returned = response["datagroups"][0]["functions"][0]
        expected = [n for n in order if n.startswith("match")][:cap] if cap else list(order)
        assert [o["name"] for o in returned["options"]] == expected
        if cap:
            assert returned["options_truncated"] is True and returned["options_total"] == 3
        assert function == {"name": "FLAG", "options": [{"name": name} for name in order]}


@pytest.mark.parametrize("patch", ["", "256", "-1", "x", "000"])
def test_malformed_cafd_version_is_not_downgraded_to_unversioned_backup_requirement(tmp_path, patch):
    svt = tmp_path / "svt.xml"
    patch_tag = f"<patchVersion>{patch}</patchVersion>" if patch else ""
    svt.write_text(
        '<svt><ecu diagAddress="40"><standardSVK><partIdentification>'
        '<processClass>CAFD</processClass><id>000017be</id><mainVersion>001</mainVersion>'
        f'<subVersion>002</subVersion>{patch_tag}</partIdentification></standardSVK></ecu></svt>',
        encoding="utf-8",
    )
    required, error = resolve_coding_backup_cafds(svt, "40")
    if patch == "000":
        assert required == ["000017be.001_002_000"] and error is None
    else:
        assert not required and error


def test_restore_validates_all_ecu_addresses_even_after_first_good_one():
    valid = '<ecu diagAddress="40"><diagnosticAddress physicalOffsetAsHex="40">64</diagnosticAddress></ecu>'
    invalid = '<ecu diagAddress="41"><diagnosticAddress physicalOffsetAsHex="42">66</diagnosticAddress></ecu>'
    assert validate_svt_xml_restore_content(ET.fromstring(f"<svt>{valid}</svt>")) is None
    for first, last in permutations((valid, invalid)):
        assert validate_svt_xml_restore_content(ET.fromstring(f"<svt>{first}{last}</svt>"))


@pytest.mark.parametrize("attr", ["diagAddr", "diagAddress", "ns:diagAddr", "ns:diagAddress"])
def test_idr_and_tal_inspection_agree_on_aliases_and_exclusions(tmp_path, attr):
    tal = tmp_path / "tal.xml"
    tal.write_text(
        f'<ns:tal xmlns:ns="urn:synthetic"><ns:talLine {attr}="40"><ns:cdDeploy/></ns:talLine>'
        '<ns:talLine diagAddress="63" status="excluded"><ns:cdDeploy/></ns:talLine></ns:tal>',
        encoding="utf-8",
    )
    active = filter_tal_lines(parse_tal_lines(ET.parse(tal).getroot()))
    assert [line.ecu_hex for line, _ in active] == ["40"]
    assert _extract_ecus_from_tal(tal) == ["0x40"]


@pytest.mark.parametrize("bad", ["+40", "4_0", "-0", "GG"])
def test_filter_generator_rejects_noncanonical_syntax_ignored_by_inspection(tmp_path, bad):
    target = tmp_path / "talfilter.xml"
    with pytest.raises(ValueError):
        build_tal_filter_xml(exclude_ecus_hex=[bad], out_path=target)
    assert not target.exists()


@pytest.mark.parametrize("addr", ["0x40", "40"])
def test_hex_to_decimal_tal_filter_round_trip(tmp_path, addr):
    target = build_tal_filter_xml(include_ecus_hex=[addr], out_path=tmp_path / "talfilter.xml")
    assert [el.text for el in ET.parse(target).findall(".//diagAdr")] == ["64"]
    with pytest.raises(ValueError):
        build_tal_filter_xml(include_ecus_hex=[addr], exclude_ecus_hex=["40"], out_path=tmp_path / "empty.xml")


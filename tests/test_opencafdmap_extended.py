"""Extended unit, real-data, and integration tests for OpenCAFDMap DTC, FA options, and FP decoders."""

from __future__ import annotations

import copy
import gzip
import json
import threading
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from bmw_ai_bridge.clients.ista_kb import IstaKnowledgeBase
from bmw_ai_bridge.diagnostics.scanner import EdiabasScanner
from bmw_ai_bridge.opencafdmap import OpenCafdMapStore
from bmw_ai_bridge.opencafdmap.dtc_index import OfflineDtcIndex, normalize_dtc_code, normalize_ecu_addr
from bmw_ai_bridge.opencafdmap.fa_options import FaOptionsValidator, _norm_opt_code, parse_zeitkriterium_yyyymm
from bmw_ai_bridge.opencafdmap.fp_decoder import (
    SOURCE_CURATED,
    SOURCE_TYPEKEY,
    SOURCE_VERIFIED,
    FpCriteriaDecoder,
)
from bmw_ai_bridge.opencafdmap.versions import (
    validate_versions_spec,
    version_matches_spec,
    version_specs_overlap,
)
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.server import create_server
from bmw_ai_bridge.ui_server import create_ui_app
from tests._helpers import _sample_f48_fa_xml

_REPO_ROOT = Path(__file__).resolve().parents[1]
_REAL_OCM_ROOT = _REPO_ROOT / "data" / "opencafdmap"
_REAL_OCM_DATA = _REAL_OCM_ROOT / "data"


def _write_gz_text(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(path, "wt", encoding="utf-8") as fh:
        fh.write(text)
    return path


@pytest.fixture(scope="module")
def real_ocm_store() -> OpenCafdMapStore:
    if not _REAL_OCM_ROOT.is_dir():
        pytest.skip("Real data/opencafdmap directory is not present")
    return OpenCafdMapStore(_REAL_OCM_ROOT)


@pytest.fixture(scope="module")
def real_dtc_index() -> OfflineDtcIndex:
    if not (_REAL_OCM_DATA / "dtc" / "faults.tsv.gz").is_file():
        pytest.skip("Real data/opencafdmap/data/dtc/faults.tsv.gz is not present")
    return OfflineDtcIndex(_REAL_OCM_DATA)


@pytest.fixture(scope="module")
def real_fa_options() -> FaOptionsValidator:
    if not (_REAL_OCM_DATA / "fa" / "options.tsv.gz").is_file():
        pytest.skip("Real data/opencafdmap/data/fa/options.tsv.gz is not present")
    return FaOptionsValidator(_REAL_OCM_DATA)


# =============================================================================
# 1. OfflineDtcIndex (dtc_index.py)
# =============================================================================


def test_dtc_index_lazy_loading_and_fail_closed_invalid_inputs() -> None:
    if not (_REAL_OCM_DATA / "dtc" / "faults.tsv.gz").is_file():
        pytest.skip("Real data/opencafdmap/data/dtc/faults.tsv.gz is not present")

    idx = OfflineDtcIndex(_REAL_OCM_DATA)
    st0 = idx.stats()
    assert st0["available"] is True
    assert st0["loaded"] is False
    assert st0["fault_codes_count"] is None
    assert st0["fault_entries_count"] is None
    assert st0["modules_count"] is None

    # Invalid DTC hex must fail closed WITHOUT decompressing faults.tsv.gz
    for bad_code in ("", "   ", "ZZZ!", "0x", "123456789", "G12345"):
        res = idx.lookup_dtc(bad_code)
        assert res["ok"] is False
        assert res["count"] == 0
        assert res["hits"] == []
        assert "Invalid hex DTC code" in res["error"]
    assert idx.stats()["loaded"] is False

    # Invalid ECU address must also fail closed without loading
    bad_addr = idx.lookup_dtc("8041B6", ecu_addr="XYZ")
    assert bad_addr["ok"] is False
    assert bad_addr["count"] == 0
    assert "Invalid hex ECU address" in bad_addr["error"]
    assert idx.lookup_module("XYZ") is None
    assert idx.stats()["loaded"] is False


def test_dtc_index_real_dataset_lookups_and_normalization(real_dtc_index: OfflineDtcIndex) -> None:
    # 6-hex F/G-series DTC
    res_lwr = real_dtc_index.lookup_dtc("8041B6")
    assert res_lwr["ok"] is True
    assert res_lwr["source"] == "opencafdmap_dtc"
    assert res_lwr["fault_hex"] == "8041B6"
    assert res_lwr["fault_decimal"] == 0x8041B6
    assert res_lwr["count"] >= 2
    assert res_lwr["total_matches"] == res_lwr["count"]
    assert res_lwr["truncated"] is False
    addrs = {h["ecu_addr"] for h in res_lwr["hits"]}
    assert "0x40" in addrs
    bdc_hit = next(h for h in res_lwr["hits"] if h["ecu_addr"] == "0x40")
    assert "Body Domain Controller" in bdc_hit["module_en"]
    assert bdc_hit["primary_en"]
    assert bdc_hit["primary_de"]

    # Truncation with limit=1 on multi-hit code
    res_lim1 = real_dtc_index.lookup_dtc("8041B6", limit=1)
    assert res_lim1["ok"] is True
    assert res_lim1["count"] == 1
    assert res_lim1["total_matches"] >= 2
    assert res_lim1["truncated"] is True

    # 0x-prefixed 6-hex with ECU address filter
    res_misfire = real_dtc_index.lookup_dtc("0x140010", ecu_addr="0x12")
    assert res_misfire["ok"] is True
    assert res_misfire["fault_hex"] == "140010"
    assert res_misfire["fault_decimal"] == 0x140010
    assert res_misfire["count"] == 1
    assert res_misfire["hits"][0]["ecu_addr"] == "0x12"
    assert res_misfire["hits"][0]["module_en"] == "Motor Electronics"
    assert "misfire" in res_misfire["hits"][0]["primary_en"].lower()

    # 4-hex E-series code normalization: 2AAF / 002AAF / 00002AAF
    r_4 = real_dtc_index.lookup_dtc("2AAF")
    r_6 = real_dtc_index.lookup_dtc("002AAF")
    r_8 = real_dtc_index.lookup_dtc("00002AAF")
    assert r_4["ok"] is True and r_4["count"] >= 1
    assert r_4["fault_hex"] == r_6["fault_hex"] == r_8["fault_hex"] == "002AAF"
    assert r_4["fault_decimal"] == 0x2AAF
    assert r_4["hits"] == r_6["hits"] == r_8["hits"]

    # Module lookup
    mod_12 = real_dtc_index.lookup_module("0x12")
    assert mod_12 == {
        "addr_hex": "0x12",
        "addr": "12",
        "title_en": "Motor Electronics",
        "title_de": "Motorelektronik",
    }
    assert real_dtc_index.lookup_module("12") == mod_12

    # Post-load stats populated
    st = real_dtc_index.stats()
    assert st["loaded"] is True
    assert isinstance(st["fault_codes_count"], int) and st["fault_codes_count"] > 1000
    assert isinstance(st["fault_entries_count"], int) and st["fault_entries_count"] >= st["fault_codes_count"]
    assert isinstance(st["modules_count"], int) and st["modules_count"] > 20


def test_dtc_index_limit_clamping_and_truncation_synthetic(tmp_path: Path) -> None:
    # Build 105 rows for the same DTC across valid 2-hex ECU addresses (01..69)
    rows = ["addr\tcode\ttexts"]
    for i in range(1, 106):
        rows.append(f"{i:02X}\tAA0001\tFault text {i}|Fehlertext {i}")
    _write_gz_text(tmp_path / "dtc" / "faults.tsv.gz", "\n".join(rows) + "\n")

    idx = OfflineDtcIndex(tmp_path)
    # limit <= 0 clamps to 1
    res_low = idx.lookup_dtc("AA0001", limit=0)
    assert res_low["ok"] is True
    assert res_low["count"] == 1
    assert res_low["total_matches"] == 105
    assert res_low["truncated"] is True

    # limit > 100 clamps to 100
    res_high = idx.lookup_dtc("AA0001", limit=999)
    assert res_high["ok"] is True
    assert res_high["count"] == 100
    assert res_high["total_matches"] == 105
    assert res_high["truncated"] is True


def test_dtc_index_edge_cases_corrupt_missing_no_pipe_invalid_addr_reload(tmp_path: Path) -> None:
    # 1. Missing files -> fail closed with ok=False
    missing_idx = OfflineDtcIndex(tmp_path / "missing")
    assert missing_idx.available is False
    res_missing = missing_idx.lookup_dtc("8041B6")
    assert res_missing["ok"] is False and res_missing["count"] == 0 and res_missing["hits"] == []
    assert "unavailable or unreadable" in str(res_missing.get("error") or "")
    assert missing_idx.lookup_module("0x12") is None

    # 2. Corrupt .tsv.gz files -> fail closed with ok=False and do not poison loaded cache
    corrupt_dir = tmp_path / "corrupt"
    (corrupt_dir / "dtc").mkdir(parents=True)
    (corrupt_dir / "dtc" / "faults.tsv.gz").write_bytes(b"not-a-valid-gzip-stream!!!")
    (corrupt_dir / "dtc" / "modules.tsv.gz").write_bytes(b"\x1f\x8b\x08\x00corrupt")
    corrupt_idx = OfflineDtcIndex(corrupt_dir)
    assert corrupt_idx.available is True
    res_corrupt = corrupt_idx.lookup_dtc("8041B6")
    assert res_corrupt["ok"] is False and res_corrupt["count"] == 0 and res_corrupt["hits"] == []
    assert "unavailable or unreadable" in str(res_corrupt.get("error") or "")
    assert corrupt_idx.stats()["loaded"] is False
    assert corrupt_idx.lookup_module("0x12") is None

    # 3. No-'|' description text, invalid ecu_addr, and reload()
    work_dir = tmp_path / "work"
    _write_gz_text(work_dir / "dtc" / "modules.tsv.gz", "addr\ttitle\n40\tBody Module Only\n")
    _write_gz_text(
        work_dir / "dtc" / "faults.tsv.gz",
        "addr\tcode\ttexts\n40\t123456\tPlain English Description Without Pipe\n",
    )
    idx = OfflineDtcIndex(work_dir)
    res_no_pipe = idx.lookup_dtc("123456")
    assert res_no_pipe["ok"] is True and res_no_pipe["count"] == 1
    hit = res_no_pipe["hits"][0]
    assert hit["primary_en"] == "Plain English Description Without Pipe"
    assert hit["primary_de"] == ""
    assert hit["module_en"] == "Body Module Only"
    assert hit["module_de"] == ""

    # Invalid ecu_addr formats
    for bad in ("123", "ZZ", "0xZZ"):
        assert normalize_ecu_addr(bad) == ""
        bad_res = idx.lookup_dtc("123456", ecu_addr=bad)
        assert bad_res["ok"] is False
    assert normalize_dtc_code("0x00002aaf") == "002AAF"

    # Update disk and verify reload() refreshes cached data
    _write_gz_text(
        work_dir / "dtc" / "faults.tsv.gz",
        "addr\tcode\ttexts\n40\t123456\tUpdated EN|Aktualisiert DE\n",
    )
    assert idx.lookup_dtc("123456")["hits"][0]["primary_en"] == "Plain English Description Without Pipe"
    idx.reload()
    assert idx.stats()["loaded"] is False
    reloaded = idx.lookup_dtc("123456")
    assert reloaded["hits"][0]["primary_en"] == "Updated EN"
    assert reloaded["hits"][0]["primary_de"] == "Aktualisiert DE"


def test_dtc_index_multithreaded_concurrent_lazy_load(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write_gz_text(tmp_path / "dtc" / "modules.tsv.gz", "addr\ttitle\n12\tDME|DME\n")
    _write_gz_text(tmp_path / "dtc" / "faults.tsv.gz", "addr\tcode\ttexts\n12\t140010\tMisfire|Aussetzer\n")

    idx = OfflineDtcIndex(tmp_path)
    load_calls = 0
    call_lock = threading.Lock()
    orig_load = OfflineDtcIndex._load_faults_file

    def _counting_load(path: Path) -> Any:
        nonlocal load_calls
        with call_lock:
            load_calls += 1
        return orig_load(path)

    monkeypatch.setattr(idx, "_load_faults_file", _counting_load)

    n_threads = 12
    barrier = threading.Barrier(n_threads)
    results: list[dict[str, Any]] = []
    errors: list[BaseException] = []
    res_lock = threading.Lock()

    def _worker() -> None:
        try:
            barrier.wait(timeout=5.0)
            r = idx.lookup_dtc("140010", ecu_addr="0x12")
            with res_lock:
                results.append(r)
        except BaseException as exc:  # noqa: BLE001
            with res_lock:
                errors.append(exc)

    threads = [threading.Thread(target=_worker) for _ in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5.0)

    assert not errors
    assert len(results) == n_threads
    assert load_calls == 1
    assert all(r["ok"] and r["count"] == 1 and r["hits"][0]["primary_en"] == "Misfire" for r in results)


# =============================================================================
# 2. FaOptionsValidator (fa_options.py)
# =============================================================================


def test_parse_zeitkriterium_yyyymm_valid_and_invalid() -> None:
    # MMYY with century pivot (yy >= 80 -> 1900 + yy, else 2000 + yy)
    assert parse_zeitkriterium_yyyymm("0316") == 201603
    assert parse_zeitkriterium_yyyymm("1122") == 202211
    assert parse_zeitkriterium_yyyymm("0795") == 199507
    assert parse_zeitkriterium_yyyymm("1279") == 207912
    assert parse_zeitkriterium_yyyymm("0180") == 198001
    assert parse_zeitkriterium_yyyymm("  0316  ") == 201603

    # YYYYMM
    assert parse_zeitkriterium_yyyymm("201603") == 201603
    assert parse_zeitkriterium_yyyymm("198001") == 198001
    assert parse_zeitkriterium_yyyymm("209912") == 209912

    # Invalid months, years, lengths, non-strings
    for bad in ("0016", "1316", "201600", "201613", "197912", "210001", "", "   ", "316", "20163", "abcd"):
        assert parse_zeitkriterium_yyyymm(bad) is None
    assert parse_zeitkriterium_yyyymm(None) is None  # type: ignore[arg-type]
    assert parse_zeitkriterium_yyyymm(316) is None  # type: ignore[arg-type]

    # Non-ASCII Unicode digits MUST be rejected
    for non_ascii in ("٠٣١٦", "０３１６", "٢٠١٦٠٣", "²⁰¹⁶⁰³"):
        assert parse_zeitkriterium_yyyymm(non_ascii) is None


def test_fa_options_real_dataset_ht33_and_11ff(
    real_ocm_store: OpenCafdMapStore,
    real_fa_options: FaOptionsValidator,
) -> None:
    tk_ht33 = real_ocm_store.lookup_typekey("HT33")
    assert tk_ht33 is not None and tk_ht33["series"] == "F48"

    # HT33 at 0316: 520 & 216 in-window, 999 unlisted
    v_0316 = real_fa_options.validate_fa_options(tk_ht33, ["520", "216", "999"], time_criteria="0316")
    assert v_0316 is not None
    assert v_0316["time_criteria_yyyymm"] == 201603
    assert v_0316["time_criteria_valid"] is True
    assert v_0316["valid_codes"] == ["520", "216"]
    assert v_0316["out_of_window"] == []
    assert v_0316["not_listed_for_typekey"] == ["999"]
    assert any("999" in w for w in v_0316["warnings"])

    # HT33 at 0320: 520 out-of-window (201507..201906), unbounded C code 216 remains valid, 999 unlisted
    v_0320 = real_fa_options.validate_fa_options(tk_ht33, ["520", "216", "999"], time_criteria="0320")
    assert v_0320 is not None
    assert v_0320["time_criteria_yyyymm"] == 202003
    assert v_0320["valid_codes"] == ["216"]
    assert any(
        d["code"] == "216" and "unbounded" in d["windows"] and any(r["flag"] == "C" for r in d["rules"])
        for d in v_0320["valid_details"]
    )
    assert [o["code"] for o in v_0320["out_of_window"]] == ["520"]
    assert v_0320["not_listed_for_typekey"] == ["999"]
    assert any("520" in w and "outside factory production window" in w for w in v_0320["warnings"])

    # 11FF (G20) at 0724 (in-window) vs 0316 (out-of-window)
    tk_11ff = real_ocm_store.lookup_typekey("11FF")
    assert tk_11ff is not None and tk_11ff["series"] == "G20"
    v_g20_0724 = real_fa_options.validate_fa_options(tk_11ff, ["999", "0BV"], time_criteria="0724")
    assert v_g20_0724 is not None
    assert v_g20_0724["valid_codes"] == ["999", "0BV"]
    assert v_g20_0724["out_of_window"] == []

    v_g20_0316 = real_fa_options.validate_fa_options(tk_11ff, ["999", "0BV"], time_criteria="0316")
    assert v_g20_0316 is not None
    assert v_g20_0316["valid_codes"] == []
    assert [o["code"] for o in v_g20_0316["out_of_window"]] == ["999", "0BV"]


def test_fa_options_lookup_typekey_options_and_sa_prefix_normalization(
    real_ocm_store: OpenCafdMapStore,
    real_fa_options: FaOptionsValidator,
) -> None:
    # SA prefix normalization
    for raw in ("520", "S0520A", "SA520", "$520", "SA0520", "S0520", "0520", "S520", "+520", "-520"):
        assert _norm_opt_code(raw) == "520"

    tk_ht33 = real_ocm_store.lookup_typekey("HT33")
    assert tk_ht33 is not None

    # Deduplicates different prefix forms of the same SA code
    norm_val = real_fa_options.validate_fa_options(
        tk_ht33, ["S0520A", "SA520", "$520"], time_criteria="0316"
    )
    assert norm_val is not None
    assert norm_val["checked_count"] == 1
    assert norm_val["valid_codes"] == ["520"]

    # lookup_typekey_options with code_filter, time_criteria, and limit
    tk_11ff = real_ocm_store.lookup_typekey("11FF")
    assert tk_11ff is not None
    res_lim = real_fa_options.lookup_typekey_options(tk_11ff, limit=5)
    assert res_lim["available"] is True
    assert res_lim["typekey"] == "11FF"
    assert res_lim["returned_count"] == 5
    assert res_lim["truncated"] is True
    assert res_lim["total_matched"] > 5

    res_filt = real_fa_options.lookup_typekey_options(tk_ht33, code_filter="SA520", time_criteria="0316")
    assert res_filt["total_matched"] == 1
    assert res_filt["options"][0]["code"] == "520"

    res_out = real_fa_options.lookup_typekey_options(tk_ht33, code_filter="520", time_criteria="0320")
    assert res_out["total_matched"] == 0

    res_bad_tc = real_fa_options.lookup_typekey_options(tk_ht33, code_filter="520", time_criteria="1399")
    assert res_bad_tc["time_criteria_valid"] is False
    assert res_bad_tc["total_matched"] == 1
    assert any("Invalid time_criteria" in w for w in res_bad_tc["warnings"])

    # Missing typekey_info / missing list_id
    assert "error" in real_fa_options.lookup_typekey_options(None)
    assert "error" in real_fa_options.lookup_typekey_options({"typekey": "XXXX", "options": ""})


def test_fa_options_lru_eviction_and_reload(tmp_path: Path) -> None:
    opts_gz = _write_gz_text(
        tmp_path / "fa" / "options.tsv.gz",
        "list\tcode\tflag\tfrom\tto\n"
        "10\t520\tO\t201507\t201906\n"
        "20\t520\tO\t201603\t202006\n"
        "30\t520\tO\t202101\t202506\n",
    )
    validator = FaOptionsValidator(tmp_path, max_cached_lists=2)

    assert "520" in validator.get_options_for_list("10")
    assert "520" in validator.get_options_for_list("20")
    assert list(validator._cache.keys()) == ["10", "20"]

    # Touch list "10" to promote it to MRU before loading list "30" -> evicts "20"
    assert "520" in validator.get_options_for_list("10")
    assert list(validator._cache.keys()) == ["20", "10"]
    assert "520" in validator.get_options_for_list("30")
    assert list(validator._cache.keys()) == ["10", "30"]

    # Update on disk and verify reload() clears cache and returns new rule
    _write_gz_text(
        opts_gz,
        "list\tcode\tflag\tfrom\tto\n"
        "10\t520\tS\t201507\t202812\n",
    )
    validator.reload()
    assert len(validator._cache) == 0
    refreshed = validator.get_options_for_list("10")
    assert refreshed["520"][0]["flag"] == "S"
    assert refreshed["520"][0]["to_ym"] == 202812


def test_fa_options_missing_and_corrupt_files(tmp_path: Path) -> None:
    missing = FaOptionsValidator(tmp_path / "missing")
    assert missing.available is False
    assert missing.validate_fa_options({"typekey": "HT33", "options": "3012"}, ["520"]) is None
    lk_missing = missing.lookup_typekey_options({"typekey": "HT33", "options": "3012"})
    assert lk_missing["available"] is False and "error" in lk_missing

    corrupt_dir = tmp_path / "corrupt"
    (corrupt_dir / "fa").mkdir(parents=True)
    (corrupt_dir / "fa" / "options.tsv.gz").write_bytes(b"corrupt-gzip-payload")
    corrupt = FaOptionsValidator(corrupt_dir)
    assert corrupt.available is True
    assert corrupt.get_options_for_list("3012") == {}
    assert corrupt.validate_fa_options({"typekey": "HT33", "options": "3012"}, ["520"]) is None


# =============================================================================
# 3. FpCriteriaDecoder (fp_decoder.py)
# =============================================================================


def _write_synthetic_fp_tables(data_dir: Path) -> Path:
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "fp_categories.tsv").write_text(
        "# cat\tname\n"
        "0\tDrive Type\n"
        "1\tDev Series\n"
        "4\tBody Style\n"
        "13\tEngine\n",
        encoding="utf-8",
    )
    (data_dir / "fp_crits_verified.tsv").write_text(
        "# crit\tcat\tlabel\tevidence\n"
        "100\t0\tVerified AWD\tverified-ev\n",
        encoding="utf-8",
    )
    (data_dir / "fp_crits_typekey.tsv").write_text(
        "# crit\tcat\tlabel\tevidence\n"
        "100\t0\tTypekey AWD\ttk-ev\n"
        "200\t1\tTypekey G20\ttk-ev-200\n"
        "7777\t1\tAmbiguous Cat 1\ttk-amb-1\n",
        encoding="utf-8",
    )
    (data_dir / "fp_crits_curated.tsv").write_text(
        "# crit\tcat\tlabel\tshort\n"
        "100\t0\tCurated AWD\tAWD?\n"
        "200\t1\tCurated G20\tG20?\n"
        "300\t13\tCurated B48 Engine\tB48?\n"
        "7777\t4\tAmbiguous Cat 4\tAMB4?\n",
        encoding="utf-8",
    )
    return data_dir


def test_fp_decoder_priority_and_provenance(tmp_path: Path) -> None:
    dec = FpCriteriaDecoder(_write_synthetic_fp_tables(tmp_path))
    assert dec.available is True
    assert dec.lookup_category(0) == "Drive Type"
    assert dec.lookup_category(999) is None

    # Priority 1: fp_verified overrides typekey & curated
    hit_100 = dec.lookup_criterion(100, 0)
    assert hit_100 is not None
    assert hit_100["label"] == "Verified AWD"
    assert hit_100["source"] == SOURCE_VERIFIED
    assert hit_100["verified"] is True
    assert hit_100["evidence"] == "verified-ev"
    assert hit_100["category_name"] == "Drive Type"

    # Priority 2: fp_typekey overrides curated
    hit_200 = dec.lookup_criterion(200, 1)
    assert hit_200 is not None
    assert hit_200["label"] == "Typekey G20"
    assert hit_200["source"] == SOURCE_TYPEKEY
    assert hit_200["verified"] is True
    assert hit_200["evidence"] == "tk-ev-200"

    # Priority 3: fp_curated has verified=False and carries short label
    hit_300 = dec.lookup_criterion(300, 13)
    assert hit_300 is not None
    assert hit_300["label"] == "Curated B48 Engine"
    assert hit_300["source"] == SOURCE_CURATED
    assert hit_300["verified"] is False
    assert hit_300["short"] == "B48?"


def test_fp_decoder_cross_category_ambiguity_safety(tmp_path: Path) -> None:
    dec = FpCriteriaDecoder(_write_synthetic_fp_tables(tmp_path))

    # crit_id 7777 exists in cat 1 and cat 4 -> cat_id=None MUST return None (fail-closed)
    assert dec.lookup_criterion(7777, cat_id=None) is None

    # Explicit cat_id resolves each accurately
    hit_c1 = dec.lookup_criterion(7777, cat_id=1)
    hit_c4 = dec.lookup_criterion(7777, cat_id=4)
    assert hit_c1 is not None and hit_c1["label"] == "Ambiguous Cat 1" and hit_c1["verified"] is True
    assert hit_c4 is not None and hit_c4["label"] == "Ambiguous Cat 4" and hit_c4["verified"] is False

    # Unambiguous crit_id resolves cleanly when cat_id=None
    hit_unamb = dec.lookup_criterion(300, cat_id=None)
    assert hit_unamb is not None and hit_unamb["cat"] == 13 and hit_unamb["label"] == "Curated B48 Engine"


def test_fp_decoder_non_destructive_enrich_fp_payload_and_nested_psdz(tmp_path: Path) -> None:
    dec = FpCriteriaDecoder(_write_synthetic_fp_tables(tmp_path))
    payload: dict[str, Any] = {
        "ok": True,
        "criteria_by_category": {
            "CATEGORY_0": [
                {"value": 100, "category_id": 0, "name_en": "PSDZ_EN_ORIG", "name_de": "PSDZ_DE_ORIG"},
            ],
            "CATEGORY_13": [
                {"value": 300, "name_en": "", "name_de": ""},
            ],
        },
        "criteria_by_category_b": {
            "CATEGORY_1": [
                {"value": 200, "category_id": 1, "name_en": "PSDZ_G20", "name_de": "PSDZ_G20_DE"},
            ],
        },
        "psdz_validation": {
            "ok": True,
            "criteria_by_category": {
                "CATEGORY_0": [{"value": 100, "name_en": "NESTED_EN", "name_de": "NESTED_DE"}],
            },
        },
    }

    dec.enrich_fp_payload(payload)

    # Original PSdZ names are NEVER overwritten
    item_a0 = payload["criteria_by_category"]["CATEGORY_0"][0]
    assert item_a0["name_en"] == "PSDZ_EN_ORIG"
    assert item_a0["name_de"] == "PSDZ_DE_ORIG"
    assert item_a0["opencafdmap_label"] == "Verified AWD"
    assert item_a0["opencafdmap_source"] == SOURCE_VERIFIED
    assert item_a0["opencafdmap_verified"] is True
    assert item_a0["opencafdmap_category"] == "Drive Type"

    item_a13 = payload["criteria_by_category"]["CATEGORY_13"][0]
    assert item_a13["opencafdmap_label"] == "Curated B48 Engine"
    assert item_a13["opencafdmap_short"] == "B48?"
    assert item_a13["opencafdmap_verified"] is False

    # Top-level summaries emitted for both A and B
    sum_a = payload["opencafdmap_fp_summary"]
    assert sum_a["decoded_count"] == 2
    assert sum_a["verified_count"] == 1
    assert "Drive Type" in sum_a["categories"]
    assert "Engine" in sum_a["categories"]
    assert "Verified AWD" in sum_a["highlights"]
    assert "B48?" in sum_a["highlights"]

    sum_b = payload["opencafdmap_fp_summary_b"]
    assert sum_b["decoded_count"] == 1
    assert sum_b["verified_count"] == 1
    assert "Dev Series" in sum_b["categories"]

    # Nested psdz_validation also enriched non-destructively
    nested = payload["psdz_validation"]
    assert nested["criteria_by_category"]["CATEGORY_0"][0]["name_en"] == "NESTED_EN"
    assert nested["criteria_by_category"]["CATEGORY_0"][0]["opencafdmap_label"] == "Verified AWD"
    assert nested["opencafdmap_fp_summary"]["decoded_count"] == 1


def test_fp_decoder_real_dataset_sanity(real_ocm_store: OpenCafdMapStore) -> None:
    assert real_ocm_store.lookup_fp_category(0) is not None
    rwd = real_ocm_store.lookup_fp_criterion(308, cat_id=0)
    assert rwd is not None and rwd["label"] == "RWD" and rwd["verified"] is True
    cur = real_ocm_store.lookup_fp_criterion(4660, cat_id=11)
    assert cur is not None and cur["source"] == SOURCE_CURATED and cur["verified"] is False


# =============================================================================
# 4. OpenCafdMapStore & enrichment.py Integration
# =============================================================================


def test_store_summary_fast_and_non_blocking() -> None:
    if not _REAL_OCM_ROOT.is_dir():
        pytest.skip("Real data/opencafdmap directory is not present")
    fresh = OpenCafdMapStore(_REAL_OCM_ROOT)
    s = fresh.summary()
    assert s["available"] is True
    assert s["dtc_index_available"] is True
    assert s["fa_options_available"] is True
    assert s["fp_decoder_available"] is True
    # summary() must remain fast and non-blocking: DTC gzip table stays unloaded
    assert fresh._dtc_index.stats()["loaded"] is False


def test_store_versioned_bdc_01_v062_lookup_and_enrich(real_ocm_store: OpenCafdMapStore) -> None:
    tbl = real_ocm_store.get_table("000017BE")
    assert tbl is not None

    hit_3076 = tbl.resolve_group("3076", "", caf_version=(62, 0, 0))
    assert hit_3076 is not None
    assert hit_3076.name == "LciMasterColor"
    assert hit_3076.source == "community_versioned"
    assert hit_3076.verified is True

    hit_3072 = tbl.resolve_group("3072", "", caf_version=(62, 0, 0))
    assert hit_3072 is not None
    assert hit_3072.name == "LaMaster0"
    assert hit_3072.source == "community_versioned"
    assert hit_3072.verified is True

    # Also verify via enrich_caf_payload on a trimmed v062 CAFD payload
    caf_payload: dict[str, Any] = {
        "ok": True,
        "caf_id": "cafd_000017be.caf.062_010_000",
        "datagroups": [
            {"did_hex": "0x3076", "name": ".", "functions": []},
            {"did_hex": "0x3072", "name": ".", "functions": []},
        ],
    }
    real_ocm_store.enrich_caf_payload("cafd_000017be.caf.062_010_000", caf_payload)
    assert caf_payload["datagroups"][0]["name"] == "LciMasterColor"
    assert caf_payload["datagroups"][1]["name"] == "LaMaster0"


def test_store_definitions_untrimmed_fallback_layout(tmp_path: Path) -> None:
    # Populate upstream-style definitions/untrimmed/{bmw,transferred}/ WITHOUT top-level untrimmed/
    _write_gz_text(
        tmp_path / "definitions" / "untrimmed" / "bmw" / "0000ABCD.tsv.gz",
        "# kind\taddr\tlhash\tstart\tend\tmask\tval\tname\n"
        "G\t3000\t*\t\t\t\t\tBmwFallbackGroup\n"
        "F\t3000\tabcd1234\t0\t0\t11111111b\t\tBmwFallbackFunc\n",
    )
    _write_gz_text(
        tmp_path / "definitions" / "untrimmed" / "transferred" / "0000ABCE.tsv.gz",
        "# kind\taddr\tlhash\tstart\tend\tmask\tval\tname\n"
        "G\t3001\t*\t\t\t\t\tTransferredFallbackGroup\n",
    )

    store = OpenCafdMapStore(tmp_path)
    s = store.summary()
    assert s["bmw_untrimmed_cafds"] == 1
    assert s["transferred_cafds"] == 1

    tbl_bmw = store.get_table("0000ABCD")
    assert tbl_bmw is not None
    g_bmw = tbl_bmw.resolve_group("3000", "")
    assert g_bmw is not None and g_bmw.name == "BmwFallbackGroup" and g_bmw.verified is True
    f_bmw = tbl_bmw.resolve_function("3000", "abcd1234", 0, 0, "11111111b")
    assert f_bmw is not None and f_bmw.name == "BmwFallbackFunc" and f_bmw.verified is True

    tbl_tr = store.get_table("0000ABCE")
    assert tbl_tr is not None
    g_tr = tbl_tr.resolve_group("3001", "")
    assert g_tr is not None and g_tr.name == "TransferredFallbackGroup" and g_tr.verified is False


def test_store_ignores_values_upstream_has_no_name_for(tmp_path: Path) -> None:
    """Upstream lists every entry a field can take; '?' means unnamed across G, F, and V."""
    _write_gz_text(
        tmp_path / "untrimmed" / "transferred" / "0000ABCF.tsv.gz",
        "# kind\taddress\tlayout_hash\tstart\tend\tmask\tvalue_hex\tname\n"
        "G\t3000\t*\t\t\t\t\t?\n"
        "F\t3000\tabcd1234\t0\t0\t11111111b\t\tSomeFunction\n"
        "F\t3000\tabcd1234\t1\t1\t11111111b\t\t?\n"
        "V\t3000\tabcd1234\t0\t0\t11111111b\t00\tnicht_aktiv\n"
        "V\t3000\tabcd1234\t0\t0\t11111111b\t8A\t?\n",
    )
    tbl = OpenCafdMapStore(tmp_path).get_table("0000ABCF")
    assert tbl is not None
    assert tbl.resolve_group("3000", "") is None
    assert tbl.resolve_function("3000", "abcd1234", 1, 1, "11111111b") is None
    known = tbl.resolve_value("3000", "abcd1234", 0, 0, "11111111b", "00")
    assert known is not None and known.name == "nicht_aktiv" and known.verified is False
    assert tbl.resolve_value("3000", "abcd1234", 0, 0, "11111111b", "8A") is None
    assert set(tbl.all_value_names_for_function("3000", "abcd1234", 0, 0, "11111111b")) == {"00"}


def test_version_specs_support_2part_and_mixed_precision_ranges() -> None:
    for spec in (
        "105_051_061-105",
        "003_017-006",
        "019_132_200-034",
        "006_028-006",
        "003_008_004-004",
        "016,103_041-104",
        "003_017",
        "003_017-",
        "-003_017",
        "003_017-006_028",
    ):
        assert validate_versions_spec(spec) == spec

    # 3-part lower to 1-part upper: 105_051_061-105
    assert version_matches_spec((105, 51, 60), "105_051_061-105") is False
    assert version_matches_spec((105, 51, 61), "105_051_061-105") is True
    assert version_matches_spec((105, 999, 999), "105_051_061-105") is True
    assert version_matches_spec((106, 0, 0), "105_051_061-105") is False

    # 2-part lower to 1-part upper: 003_017-006
    assert version_matches_spec((3, 16, 999), "003_017-006") is False
    assert version_matches_spec((3, 17, 0), "003_017-006") is True
    assert version_matches_spec((6, 999, 999), "003_017-006") is True
    assert version_matches_spec((7, 0, 0), "003_017-006") is False

    # Single 2-part token: 003_017 -> (3, 17, 0)..(3, 17, 999)
    assert version_matches_spec((3, 16, 999), "003_017") is False
    assert version_matches_spec((3, 17, 0), "003_017") is True
    assert version_matches_spec((3, 17, 999), "003_017") is True
    assert version_matches_spec((3, 18, 0), "003_017") is False

    assert version_specs_overlap("003_017-006", "006_028-006") is True
    assert version_specs_overlap("003_017-003_018", "003_019-004") is False

    # Reversed mixed-precision range must still fail validation
    with pytest.raises(ValueError, match="lower bound"):
        validate_versions_spec("105_051_061-104")
    with pytest.raises(ValueError, match="lower bound"):
        validate_versions_spec("006_028-006_027")


def test_store_real_bdc_fzd2_mixed_precision_and_flm2_inferred_unverified(
    real_ocm_store: OpenCafdMapStore,
) -> None:
    # Real BDC.tsv: 00005FA9 3090 16..16 11110000b VOKO_SHZ_ALHZ (105_051_061-105)
    bdc_tbl = real_ocm_store.get_table("00005FA9")
    assert bdc_tbl is not None
    assert bdc_tbl.resolve_function("3090", "", 16, 16, "11110000b", caf_version=(105, 51, 60)) is None
    fn_bdc = bdc_tbl.resolve_function("3090", "", 16, 16, "11110000b", caf_version=(105, 51, 61))
    assert fn_bdc is not None and fn_bdc.name == "VOKO_SHZ_ALHZ" and fn_bdc.source == "community_versioned"
    val_bdc = bdc_tbl.resolve_value("3090", "", 16, 16, "11110000b", "0F", caf_version=(105, 99, 0))
    assert val_bdc is not None and val_bdc.name == "VOKO_aktive_alle_Sitze"

    # Real FZD2.tsv: 00001D92 3002 6..6 00100000b DWA Motor Remote (003_017-006)
    fzd_tbl = real_ocm_store.get_table("00001D92")
    assert fzd_tbl is not None
    assert fzd_tbl.resolve_function("3002", "", 6, 6, "00100000b", caf_version=(3, 16, 99)) is None
    fn_fzd = fzd_tbl.resolve_function("3002", "", 6, 6, "00100000b", caf_version=(3, 17, 0))
    assert fn_fzd is not None and fn_fzd.name == "DWA Motor Remote" and fn_fzd.source == "community_versioned"
    val_fzd = fzd_tbl.resolve_value("3002", "", 6, 6, "00100000b", "01", caf_version=(6, 10, 0))
    assert val_fzd is not None and val_fzd.name == "aktiv"

    # Real FLM2.tsv: CAFD 00006DF0 rows say "inferred for 6DF0" -> verified=False, while 000043AF stays verified=True
    flm_6df0 = real_ocm_store.get_table("00006DF0")
    assert flm_6df0 is not None
    grp_6df0 = flm_6df0.resolve_group("300C", "")
    assert grp_6df0 is not None and grp_6df0.name == "Matrix1" and grp_6df0.verified is False
    fn_6df0 = flm_6df0.resolve_function("300A", "", 0, 251, "11111111b")
    assert fn_6df0 is not None and fn_6df0.name == "Staging1_Data" and fn_6df0.verified is False

    flm_43af = real_ocm_store.get_table("000043AF")
    assert flm_43af is not None
    grp_43af = flm_43af.resolve_group("300B", "")
    assert grp_43af is not None and grp_43af.name == "Matrix1" and grp_43af.verified is True


def test_store_marks_borrowed_esys_plus_names_in_community_tsv_unverified(
    real_ocm_store: OpenCafdMapStore,
) -> None:
    """names/DSC.tsv borrows C_EPBI_Remote_Start from CAFD 00003D72 (E-Sys Plus) -> verified=False."""
    for cid in ("00007252", "0000AA19"):
        tbl = real_ocm_store.get_table(cid)
        assert tbl is not None
        fn = tbl.resolve_function("3007", "", 0, 0, "10000000b")
        assert fn is not None and fn.name == "C_EPBI_Remote_Start" and fn.verified is False
        val = tbl.resolve_value("3007", "", 0, 0, "10000000b", "01")
        assert val is not None and val.name == "aktiv" and val.verified is False


def test_enrich_fa_decode_attaches_option_window_warnings_and_fp_summary(
    real_ocm_store: OpenCafdMapStore,
) -> None:
    payload: dict[str, Any] = {
        "ok": True,
        "type_key": "HT33",
        "series": "F048",
        "time_criteria": "0320",
        "sa_codes": ["520", "216", "999"],
        "criteria_by_category": {
            "CATEGORY_0": [{"value": 308, "category_id": 0, "name_en": ""}],
            "CATEGORY_1": [{"value": 3276, "category_id": 1, "name_en": ""}],
        },
    }
    real_ocm_store.enrich_fa_decode(payload)

    ocm_fa = payload["opencafdmap_fa"]
    assert ocm_fa["typekey_info"]["typekey"] == "HT33"
    opt_val = ocm_fa["option_window_validation"]
    assert opt_val["time_criteria"] == "0320"
    assert opt_val["time_criteria_yyyymm"] == 202003
    assert opt_val["valid_codes"] == ["216"]
    assert [o["code"] for o in opt_val["out_of_window"]] == ["520"]
    assert opt_val["not_listed_for_typekey"] == ["999"]
    assert "typekey_option_warnings" in ocm_fa and len(ocm_fa["typekey_option_warnings"]) >= 2

    fp_sum = payload["opencafdmap_fp_summary"]
    assert fp_sum["decoded_count"] == 2
    assert fp_sum["verified_count"] == 2
    assert "RWD" in fp_sum["highlights"]
    assert "G20" in fp_sum["highlights"]


# =============================================================================
# 5. MCP Tools, Scanner & Cockpit UI Integration (lightweight fakes — NO Java/C#)
# =============================================================================


class _FailingIstaKb:
    def lookup_fault_in_kb(self, fault_hex: str, model_filter: str = "", limit: int = 15) -> dict[str, Any]:
        return {"ok": False, "error": "ISTA SQLite DBs offline in test", "results": [], "count": 0}


class _FailingIstaNet:
    def call(self, cmd: str, params: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
        return {"ok": False, "error": f"Worker {cmd} unavailable in test", "hits": [], "matches": [], "count": 0}


def _make_isolated_server(
    cfg: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    real_ocm_store: OpenCafdMapStore,
    *,
    fake_kb: Any | None = None,
    fake_net: Any | None = None,
    fake_java: Any | None = None,
) -> tuple[ExecutionOrchestrator, dict[str, Any]]:
    cfg_l = copy.deepcopy(cfg)
    cfg_l.paths.data_dir = tmp_path / "mcp_data"
    cfg_l.safety.bus_mutex_name = f"Local\\BmwAiBridge_OcmExt_{tmp_path.name}"
    cfg_l.safety.bus_state_file = str(tmp_path / "bus_state.json")
    cfg_l.ensure_data_dirs()

    orch = ExecutionOrchestrator(cfg_l)
    monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
    if fake_kb is not None:
        orch.ista_kb = fake_kb
    if fake_net is not None:
        orch.ista_net = fake_net
    if fake_java is not None:
        orch.esys_java = fake_java

    # Reuse the module-scoped real_ocm_store so no subprocesses or duplicate gzip loads happen
    monkeypatch.setattr("bmw_ai_bridge.tools.context.OpenCafdMapStore", lambda *_a, **_kw: real_ocm_store)
    mcp = create_server(cfg_l, orchestrator=orch)
    return orch, mcp._tool_manager._tools


def test_mcp_ista_fault_lookup_offline_opencafdmap_fallback(
    cfg: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    real_ocm_store: OpenCafdMapStore,
) -> None:
    orch, tools = _make_isolated_server(
        cfg,
        tmp_path,
        monkeypatch,
        real_ocm_store,
        fake_kb=_FailingIstaKb(),
        fake_net=_FailingIstaNet(),
    )
    try:
        res = json.loads(tools["ista_fault_lookup"].fn(fault_hex="8041B6"))
        assert res["ok"] is True
        assert res["partial"] is True
        assert res["sources_ok"] == {"ista_kb": False, "ediabas_prg": False, "opencafdmap_dtc": True}
        assert res["opencafdmap_dtc_count"] > 0
        assert len(res["opencafdmap_dtc_hits"]) == res["opencafdmap_dtc_count"]
        assert res["fault_decimal"] == 0x8041B6
        assert "kb_error" in res and "prg_error" in res
    finally:
        orch.close()


def test_mcp_ista_calculate_test_plan_includes_opencafdmap_dtc(
    cfg: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    real_ocm_store: OpenCafdMapStore,
) -> None:
    orch, tools = _make_isolated_server(
        cfg,
        tmp_path,
        monkeypatch,
        real_ocm_store,
        fake_kb=_FailingIstaKb(),
        fake_net=_FailingIstaNet(),
    )
    try:
        res = json.loads(tools["ista_calculate_test_plan"].fn(fault_codes_hex=["8041B6", "2AAF"]))
        assert res["ok"] is True
        assert res["partial"] is True
        plan = res["test_plan"]
        assert len(plan) == 2
        for item in plan:
            assert item["sources_ok"]["opencafdmap_dtc"] is True
            assert len(item["opencafdmap_dtc_hits"]) > 0
            assert item["fault_decimal"] is not None
    finally:
        orch.close()


def test_mcp_esys_fa_edit_enriches_fp_before_pop_and_validates_option_windows(
    cfg: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    real_ocm_store: OpenCafdMapStore,
) -> None:
    class _FakeEsysJava:
        def call(self, cmd: str, params: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
            assert cmd == "decode_fa_fp"
            return {
                "ok": True,
                "valid": True,
                "valid_b": True,
                "standard_fa": {"type_key": "HT33", "time_criteria": "0316"},
                "standard_fa_b": {"type_key": "HT33", "time_criteria": "0320"},
                "criteria_by_category": {
                    "CATEGORY_0": [{"value": 308, "category_id": 0, "name_en": ""}],
                    "CATEGORY_1": [{"value": 3276, "category_id": 1, "name_en": ""}],
                },
                "criteria_by_category_b": {
                    "CATEGORY_0": [{"value": 308, "category_id": 0, "name_en": ""}],
                },
            }

        def close(self) -> None:
            pass

    orch, tools = _make_isolated_server(
        cfg,
        tmp_path,
        monkeypatch,
        real_ocm_store,
        fake_java=_FakeEsysJava(),
    )
    try:
        src_fa = _sample_f48_fa_xml(tmp_path / "FA_F48.xml", type_key="HT33", time_criteria="0316")
        res = json.loads(
            tools["esys_fa_edit"].fn(
                fa_xml_path=str(src_fa),
                set_time_criteria="0320",
                add_salapa=["520", "216", "999"],
                validate_with_psdz=True,
                include_fp_criteria=False,
                dry_run=True,
            )
        )
        assert res["ok"] is True
        psdz_val = res["psdz_validation"]
        # Both criteria_by_category and criteria_by_category_b were popped because include_fp_criteria=False,
        # YET opencafdmap_fp_summary and opencafdmap_fp_summary_b were computed BEFORE popping!
        assert "criteria_by_category" not in psdz_val
        assert "criteria_by_category_b" not in psdz_val
        assert psdz_val["criteria_category_count"] == 2
        assert psdz_val["criteria_category_b_count"] == 1
        assert psdz_val["opencafdmap_fp_summary"]["decoded_count"] == 2
        assert psdz_val["opencafdmap_fp_summary_b"]["decoded_count"] == 1
        assert "RWD" in psdz_val["opencafdmap_fp_summary"]["highlights"]
        assert "RWD" in psdz_val["opencafdmap_fp_summary_b"]["highlights"]

        # option_window_validation emitted via time_criteria_hint="0320"
        opt_val = res["opencafdmap_fa"]["option_window_validation"]
        assert opt_val["typekey"] == "HT33"
        assert opt_val["time_criteria"] == "0320"
        assert opt_val["time_criteria_yyyymm"] == 202003
        assert "216" in opt_val["valid_codes"]
        assert any(o["code"] == "520" for o in opt_val["out_of_window"])
        assert "999" in opt_val["not_listed_for_typekey"]
    finally:
        orch.close()


def test_ediabas_scanner_opencafdmap_dtc_fallback_and_addr_retry(
    real_ocm_store: OpenCafdMapStore,
) -> None:
    class _EmptyKb:
        def lookup_fault_in_kb(self, fault_hex: str, model_filter: str = "", limit: int = 2) -> dict[str, Any]:
            return {"ok": True, "results": [], "count": 0}

    class _FakeScannerNet:
        def __init__(self, ecu_addr_int: int) -> None:
            self.ecu_addr_int = ecu_addr_int

        def call(self, cmd: str, params: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
            if cmd == "ediabas_job":
                job = params.get("job")
                if job == "IDENT":
                    return {
                        "ok": True,
                        "sets": [{}, {"VARIANTE": "bdc_g11", "ID_SG_ADR": self.ecu_addr_int}],
                    }
                if job == "FS_LESEN":
                    return {
                        "ok": True,
                        "sets": [{}, {"F_ORT_NR": 0x8041B6, "F_ORT_TEXT": "", "F_VORHANDEN_TEXT": "present"}],
                    }
            if cmd == "ediabas_lookup_dtc":
                return {"ok": True, "hits": [], "count": 0}
            return {"ok": False, "error": f"unexpected cmd {cmd}"}

    class _SpyOcmStore:
        available = True

        def __init__(self, inner: OpenCafdMapStore) -> None:
            self._inner = inner
            self.calls: list[tuple[str, str]] = []

        def lookup_dtc(self, fault_hex: str, *, ecu_addr: str = "", limit: int = 15) -> dict[str, Any]:
            self.calls.append((fault_hex, ecu_addr))
            return self._inner.lookup_dtc(fault_hex, ecu_addr=ecu_addr, limit=limit)

    # Case A: ECU addr 0x40 matches 8041B6 on the first lookup (no retry needed)
    spy_direct = _SpyOcmStore(real_ocm_store)
    scanner_a = EdiabasScanner(_FakeScannerNet(0x40), ista_kb=_EmptyKb(), ocm_store=spy_direct)
    summary_a = scanner_a.scan_ecus(
        ["g_cas"],
        interface="ENET",
        remote_host="169.254.1.1",
        decode_kb_dtcs=True,
        decode_prg_dtcs=True,
    )
    assert summary_a.ok is True
    assert len(summary_a.faults_summary) == 1
    fault_a = summary_a.faults_summary[0]
    assert spy_direct.calls == [("8041B6", "0x40")]
    assert fault_a["opencafdmap_dtc_hits"][0]["ecu_addr"] == "0x40"
    assert fault_a["description"]

    # Case B: ECU addr 0x63 has no 8041B6 hit -> retries WITHOUT ecu_addr; P1-43 puts cross-ECU match in description_suggestions (not direct description)
    spy_retry = _SpyOcmStore(real_ocm_store)
    scanner_b = EdiabasScanner(_FakeScannerNet(0x63), ista_kb=_EmptyKb(), ocm_store=spy_retry)
    summary_b = scanner_b.scan_ecus(
        ["g_cas"],
        interface="ENET",
        remote_host="169.254.1.1",
        decode_kb_dtcs=True,
        decode_prg_dtcs=True,
    )
    assert summary_b.ok is True
    assert len(summary_b.faults_summary) == 1
    fault_b = summary_b.faults_summary[0]
    assert spy_retry.calls == [("8041B6", "0x63"), ("8041B6", "")]
    assert "opencafdmap_dtc_hits" not in fault_b
    assert not fault_b.get("description")
    suggestions = fault_b.get("description_suggestions") or []
    assert len(suggestions) > 0
    assert all(s.get("ecu_match") is False for s in suggestions)


def test_cockpit_ui_api_ista_fault_offline_fallback_and_invalid_hex(
    cfg: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    real_ocm_store: OpenCafdMapStore,
) -> None:
    cfg_ui = copy.deepcopy(cfg)
    cfg_ui.paths.data_dir = tmp_path / "ui_data"
    cfg_ui.paths.ista_sqlitedbs = tmp_path / "missing_ista_sqlitedbs"
    cfg_ui.safety.bus_mutex_name = f"Local\\BmwAiBridge_UiOcm_{tmp_path.name}"
    cfg_ui.safety.bus_state_file = str(tmp_path / "ui_bus.json")
    cfg_ui.ensure_data_dirs()

    # Point UI's OpenCafdMapStore at the real module-scoped store; keep IstaKnowledgeBase real with absent SQLite DBs
    monkeypatch.setattr("bmw_ai_bridge.ui.server.OpenCafdMapStore", lambda *_a, **_kw: real_ocm_store)
    kb = IstaKnowledgeBase(cfg_ui)
    try:
        app = create_ui_app(cfg_ui, ista_kb=kb)
        with TestClient(app) as client:
            # Valid hex with absent ISTA+ DBs -> served via OpenCAFDMap offline fallback
            r_ok = client.get("/api/ista/fault/8041B6")
            assert r_ok.status_code == 200
            body_ok = r_ok.json()
            assert body_ok["ok"] is True
            assert body_ok["offline_fallback"] is True
            assert "error" not in body_ok
            assert body_ok["opencafdmap_dtc_count"] > 0
            assert len(body_ok["opencafdmap_dtc_hits"]) == body_ok["opencafdmap_dtc_count"]
            assert body_ok["fault_decimal"] == 0x8041B6 or body_ok["fault_decimal"] == str(0x8041B6)
            assert body_ok.get("kb_error")

            # Invalid and zero fault hex MUST return HTTP 400 ERR_INVALID_INPUT immediately
            for bad_hex in ("ZZZ!", "0", "000000", "12345678"):
                r_bad = client.get(f"/api/ista/fault/{bad_hex}")
                assert r_bad.status_code == 400, (bad_hex, r_bad.text)
                body_bad = r_bad.json()
                assert body_bad["ok"] is False
                assert body_bad["error_code"] == "ERR_INVALID_INPUT"
                assert "Invalid fault_hex" in str(body_bad.get("error") or "")
                assert body_bad.get("offline_fallback") is not True
    finally:
        kb.close()


# =============================================================================
# 6. Audit Regressions (All 13 Verified Findings)
# =============================================================================


def test_audit_zero_and_invalid_dtc_rejected_upfront_in_ista_fault_lookup(
    cfg: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    real_ocm_store: OpenCafdMapStore,
) -> None:
    calls: list[str] = []

    class _SpyKb:
        def lookup_fault_in_kb(self, fault_hex: str, **kw: Any) -> dict[str, Any]:
            calls.append(f"kb:{fault_hex}")
            return {"ok": True, "results": [], "count": 0}

    class _SpyNet:
        def call(self, cmd: str, params: dict[str, Any] | None = None, **kw: Any) -> dict[str, Any]:
            calls.append(f"net:{cmd}")
            return {"ok": True, "hits": [], "count": 0}

    orch, tools = _make_isolated_server(
        cfg,
        tmp_path,
        monkeypatch,
        real_ocm_store,
        fake_kb=_SpyKb(),
        fake_net=_SpyNet(),
    )
    try:
        for bad_hex in ("", "   ", "0", "000000", "0x0", "12345678", "ZZZ!"):
            res = json.loads(tools["ista_fault_lookup"].fn(fault_hex=bad_hex))
            assert res["ok"] is False, (bad_hex, res)
            assert res["error_code"] == "ERR_INVALID_INPUT", (bad_hex, res)
        assert calls == []
    finally:
        orch.close()


def test_audit_missing_faults_pack_does_not_fake_ok_or_partial_or_bypass_test_plan_error(
    cfg: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Store directory exists (available=True) WITHOUT data/dtc/faults.tsv.gz
    ocm_no_dtc_root = tmp_path / "ocm_no_dtc"
    (ocm_no_dtc_root / "data").mkdir(parents=True)
    store_no_dtc = OpenCafdMapStore(ocm_no_dtc_root)
    assert store_no_dtc.available is True
    assert store_no_dtc._dtc_index.available is False

    class _OkKb:
        def lookup_fault_in_kb(self, fault_hex: str, **kw: Any) -> dict[str, Any]:
            return {"ok": True, "fault_hex": fault_hex, "fault_decimal": int(fault_hex, 16), "results": [], "count": 0}

    class _OkNet:
        def call(self, cmd: str, params: dict[str, Any] | None = None, **kw: Any) -> dict[str, Any]:
            return {"ok": True, "hits": [], "matches": [], "count": 0}

    # Case A: KB + PRG + ABL all succeed, optional faults.tsv.gz absent -> partial MUST stay False, no spurious error
    orch_ok, tools_ok = _make_isolated_server(
        cfg,
        tmp_path / "ok_case",
        monkeypatch,
        store_no_dtc,
        fake_kb=_OkKb(),
        fake_net=_OkNet(),
    )
    try:
        fl_ok = json.loads(tools_ok["ista_fault_lookup"].fn(fault_hex="8041B6"))
        assert fl_ok["ok"] is True
        assert fl_ok["partial"] is False
        assert fl_ok["sources_ok"] == {"ista_kb": True, "ediabas_prg": True, "opencafdmap_dtc": False}
        assert "opencafdmap_dtc_error" not in fl_ok

        tp_ok = json.loads(tools_ok["ista_calculate_test_plan"].fn(fault_codes_hex=["8041B6"]))
        assert tp_ok["ok"] is True
        assert tp_ok["partial"] is False
        assert tp_ok["test_plan"][0]["source_errors"] == {}
    finally:
        orch_ok.close()

    # Case B: KB + PRG + ABL all fail, optional faults.tsv.gz absent -> ok=False & ERR_TEST_PLAN_SOURCES_FAILED
    orch_fail, tools_fail = _make_isolated_server(
        cfg,
        tmp_path / "fail_case",
        monkeypatch,
        store_no_dtc,
        fake_kb=_FailingIstaKb(),
        fake_net=_FailingIstaNet(),
    )
    try:
        fl_fail = json.loads(tools_fail["ista_fault_lookup"].fn(fault_hex="8041B6"))
        assert fl_fail["ok"] is False
        assert fl_fail["partial"] is False

        tp_fail = json.loads(tools_fail["ista_calculate_test_plan"].fn(fault_codes_hex=["8041B6"]))
        assert tp_fail["ok"] is False
        assert tp_fail["error_code"] == "ERR_TEST_PLAN_SOURCES_FAILED"
    finally:
        orch_fail.close()


def test_audit_fa_options_corrupt_deflate_zlib_error_no_crash_and_no_cache_poison(tmp_path: Path) -> None:
    opts_gz = tmp_path / "fa" / "options.tsv.gz"
    opts_gz.parent.mkdir(parents=True)
    # Valid gzip header followed by corrupt deflate stream -> triggers zlib.error during decompression
    opts_gz.write_bytes(b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\xff\xff\xff\xff\xff\xff\xff\xff")

    validator = FaOptionsValidator(tmp_path)
    assert validator.available is True
    assert validator.get_options_for_list("10") == {}
    assert "10" not in validator._cache

    # Also verify code_filter with prefix-only punctuation returns 0 matches (not all options)
    _write_gz_text(
        opts_gz,
        "list\tcode\tflag\tfrom\tto\n"
        "10\t520\tO\t201507\t201906\n"
        "10\t216\tC\t\t\n",
    )
    tk_info = {"typekey": "HT33", "series": "F48", "main_series": "F048", "options": "10"}
    assert len(validator.get_options_for_list("10")) == 2
    for punct_filter in ("$", "+", "-", "$+-"):
        res_punct = validator.lookup_typekey_options(tk_info, code_filter=punct_filter)
        assert res_punct["total_matched"] == 0, (punct_filter, res_punct)
        assert res_punct["options"] == []


def test_audit_enrich_fa_decode_edited_standard_fa_precedence_and_empty_sa_hint(
    real_ocm_store: OpenCafdMapStore,
) -> None:
    # edited_standard_fa must take precedence over source standard_fa for typekey, series, and time_criteria
    payload: dict[str, Any] = {
        "ok": True,
        "standard_fa": {"type_key": "HT33", "series": "F048", "time_criteria": "0316", "sa_codes": ["520"]},
        "edited_standard_fa": {"type_key": "11FF", "series": "G020", "time_criteria": "0724", "sa_codes": ["999"]},
    }
    real_ocm_store.enrich_fa_decode(payload)
    ocm_fa = payload["opencafdmap_fa"]
    assert ocm_fa["typekey_info"]["typekey"] == "11FF"
    assert ocm_fa["option_window_validation"]["typekey"] == "11FF"
    assert ocm_fa["option_window_validation"]["time_criteria"] == "0724"

    # Explicit sa_codes_hint=[] MUST NOT fall back to checking source standard_fa sa_codes
    payload_empty: dict[str, Any] = {
        "ok": True,
        "standard_fa": {"type_key": "HT33", "series": "F048", "time_criteria": "0320", "sa_codes": ["520", "999"]},
        "edited_standard_fa": {"type_key": "HT33", "series": "F048", "time_criteria": "0320", "sa_codes": []},
    }
    real_ocm_store.enrich_fa_decode(payload_empty, sa_codes_hint=[])
    ocm_empty = payload_empty.get("opencafdmap_fa") or {}
    assert "option_window_validation" not in ocm_empty
    assert "series_sa_warnings" not in ocm_empty


def test_audit_sa_normalization_parity_s0xxxa_and_sa0xxx(real_ocm_store: OpenCafdMapStore) -> None:
    base = real_ocm_store.lookup_sa("520")
    assert base is not None
    for variant in ("520", "0520", "S520", "S0520", "SA520", "SA0520", "S0520A", "$520", "+S0520A"):
        assert real_ocm_store.lookup_sa(variant) == base, variant
        assert real_ocm_store.check_code_for_series("F48", variant, kind="SA") is True, variant


def test_audit_fp_decoder_unicode_digits_rejected_and_blank_category_id_fallback(tmp_path: Path) -> None:
    dec = FpCriteriaDecoder(_write_synthetic_fp_tables(tmp_path))
    payload: dict[str, Any] = {
        "ok": True,
        "criteria_by_category": {
            "CATEGORY_1": [
                # Blank category_id must keep fallback_cat_id=1 so ambiguous crit 7777 resolves to cat 1!
                {"value": 7777, "category_id": "", "name_en": ""},
                {"value": 7777, "category_id": "   ", "name_en": ""},
                # Unicode digits in value MUST be rejected (not coerced to 100 or 200)
                {"value": "٢٠٠", "category_id": 1, "name_en": ""},
                {"value": "２００", "category_id": "１", "name_en": ""},
            ],
        },
    }
    dec.enrich_fp_payload(payload)
    items = payload["criteria_by_category"]["CATEGORY_1"]
    assert items[0]["opencafdmap_label"] == "Ambiguous Cat 1"
    assert items[1]["opencafdmap_label"] == "Ambiguous Cat 1"
    assert "opencafdmap_label" not in items[2]
    assert "opencafdmap_label" not in items[3]
    assert payload["opencafdmap_fp_summary"]["decoded_count"] == 2


def test_audit_reload_thread_race_safety(tmp_path: Path) -> None:
    _write_gz_text(tmp_path / "dtc" / "modules.tsv.gz", "addr\ttitle\n12\tDME|DME\n")
    _write_gz_text(tmp_path / "dtc" / "faults.tsv.gz", "addr\tcode\ttexts\n12\t140010\tMisfire|Aussetzer\n")
    _write_gz_text(tmp_path / "fa" / "options.tsv.gz", "list\tcode\tflag\tfrom\tto\n10\t520\tO\t201507\t201906\n")
    _write_synthetic_fp_tables(tmp_path)

    dtc = OfflineDtcIndex(tmp_path)
    fa = FaOptionsValidator(tmp_path)
    fp = FpCriteriaDecoder(tmp_path)
    stop = threading.Event()
    errors: list[BaseException] = []

    def _reloader() -> None:
        try:
            for _ in range(30):
                dtc.reload()
                fa.reload()
                fp.reload()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)
        finally:
            stop.set()

    def _reader() -> None:
        try:
            while not stop.is_set():
                r = dtc.lookup_dtc("140010")
                assert r["ok"] is True
                opts = fa.get_options_for_list("10")
                assert "520" in opts
                hit = fp.lookup_criterion(100, 0)
                assert hit is not None and hit["label"] == "Verified AWD"
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=_reloader)] + [threading.Thread(target=_reader) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10.0)
    assert not errors


def test_audit_esys_fa_edit_nonfatal_fp_enrich_and_kis_decode_no_double_enrich(
    cfg: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    real_ocm_store: OpenCafdMapStore,
) -> None:
    class _FakeJava:
        def call(self, cmd: str, params: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
            return {
                "ok": True,
                "valid": True,
                "valid_b": True,
                "standard_fa": {"type_key": "HT33", "time_criteria": "0316"},
                "criteria_by_category": {"CATEGORY_0": [{"value": 308, "category_id": 0}]},
                "criteria_by_category_b": {"CATEGORY_0": [{"value": 308, "category_id": 0}]},
            }

        def close(self) -> None:
            pass

    class _SpyStore:
        available = True

        def __init__(self, *, fail_fp: bool = False) -> None:
            self.fail_fp = fail_fp
            self.fp_calls = 0
            self.fa_decode_calls = 0

        def enrich_fp_payload(self, payload: dict[str, Any]) -> dict[str, Any]:
            self.fp_calls += 1
            if self.fail_fp:
                raise RuntimeError("boom in fp enrich")
            return payload

        def enrich_fa_decode(self, res: dict[str, Any], **kw: Any) -> dict[str, Any]:
            self.fa_decode_calls += 1
            return res

    # 1. Failing enrich_fp_payload in esys_fa_edit must NOT corrupt PSdZ validation
    spy_fail = _SpyStore(fail_fp=True)
    orch1, tools1 = _make_isolated_server(
        cfg, tmp_path / "fa_nonfatal", monkeypatch, spy_fail, fake_java=_FakeJava()  # type: ignore[arg-type]
    )
    try:
        src_fa = _sample_f48_fa_xml(tmp_path / "FA_nonfatal.xml", type_key="HT33", time_criteria="0316")
        res_edit = json.loads(
            tools1["esys_fa_edit"].fn(
                fa_xml_path=str(src_fa),
                validate_with_psdz=True,
                include_fp_criteria=False,
                dry_run=True,
            )
        )
        assert res_edit["ok"] is True
        assert res_edit["psdz_validation"]["ok"] is True
        assert "criteria_by_category" not in res_edit["psdz_validation"]
        assert "criteria_by_category_b" not in res_edit["psdz_validation"]
        assert res_edit["psdz_validation"]["criteria_category_count"] == 1
        assert res_edit["psdz_validation"]["criteria_category_b_count"] == 1
        assert spy_fail.fp_calls == 1
    finally:
        orch1.close()

    # 2. esys_kis_explorer(action="decode_fa_fp") calls enrich_fa_decode only (no redundant direct enrich_fp_payload)
    spy_kis = _SpyStore(fail_fp=False)
    orch2, tools2 = _make_isolated_server(
        cfg, tmp_path / "kis_once", monkeypatch, spy_kis, fake_java=_FakeJava()  # type: ignore[arg-type]
    )
    try:
        src_fa2 = _sample_f48_fa_xml(tmp_path / "FA_kis.xml", type_key="HT33", time_criteria="0316")
        res_kis = json.loads(tools2["esys_kis_explorer"].fn(action="decode_fa_fp", fa_xml_path=str(src_fa2)))
        assert res_kis["ok"] is True
        assert spy_kis.fa_decode_calls == 1
        assert spy_kis.fp_calls == 0
    finally:
        orch2.close()

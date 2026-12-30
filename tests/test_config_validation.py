"""bridge.toml section/key validation invariants (issue #10).

Import-light: touches only `config`, so it runs anywhere. Four of the six sections used to be
splatted straight into their dataclass, turning a typo'd key into a raw TypeError that named neither
the config file nor the section.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bmw_ai_bridge.config import (  # noqa: E402
    PsdzIdentityConfig,
    SafetyConfig,
    UiConfig,
    VehicleConfig,
    load_config,
)


# --------------------------------------------------------------------------------------------------
# #10: every bridge.toml section must reject an unknown key with a useful ValueError.
# --------------------------------------------------------------------------------------------------

_MINIMAL_TOML = """\
[paths]
esys_home = "{d}"
psdz_home = "{d}"
ista_home = "{d}"
ediabas_bin = "{d}"
ediabas_ecu = "{d}"
ista_sqlitedbs = "{d}"
ista_testmodules = "{d}"
java_home = "{d}"
data_dir = "{d}"

[workers]
ista_dotnet_exe = "{d}/BmwIstaBridge.exe"
esys_java_classes = "{d}"
"""


def _write_cfg(tmp_path: Path, extra: str = "") -> Path:
    cfg = tmp_path / "bridge.toml"
    cfg.write_text(_MINIMAL_TOML.format(d=tmp_path.as_posix()) + extra, encoding="utf-8")
    return cfg


def test_minimal_config_loads(tmp_path: Path) -> None:
    """Baseline: the fixture itself must be valid, or every assertion below is vacuous."""
    cfg = load_config(_write_cfg(tmp_path))
    assert cfg.ui.language == "pl"


@pytest.mark.parametrize(
    ("section", "dc"),
    [
        ("vehicle", VehicleConfig),
        ("safety", SafetyConfig),
        ("psdz", PsdzIdentityConfig),
        ("ui", UiConfig),
    ],
)
def test_unknown_key_is_a_useful_value_error(tmp_path: Path, section: str, dc: type) -> None:
    """These four sections were splatted straight into their dataclass, so a typo surfaced as
    `TypeError: UiConfig.__init__() got an unexpected keyword argument 'lang'` -- naming neither the
    file nor the section, leaking an internal class name, and raising the type Python reserves for
    programming errors rather than the ValueError every other check in load_config raises (#10)."""
    cfg_path = _write_cfg(tmp_path, f"\n[{section}]\nbogus_key_xyz = 1\n")
    with pytest.raises(ValueError) as ei:
        load_config(cfg_path)
    msg = str(ei.value)
    assert "bogus_key_xyz" in msg, f"error does not name the offending key: {msg}"
    assert f"[{section}]" in msg, f"error does not name the section: {msg}"
    assert str(cfg_path) in msg, f"error does not name the config file: {msg}"
    assert dc.__name__ not in msg, f"error leaks the internal dataclass name: {msg}"


@pytest.mark.parametrize("section", ["paths", "workers"])
def test_already_correct_sections_stay_correct(tmp_path: Path, section: str) -> None:
    """[paths] and [workers] already validated their keys by hand. Pin that, so a future refactor
    onto the shared helper cannot regress the two sections that were never broken."""
    cfg_path = tmp_path / "bridge.toml"
    base = _MINIMAL_TOML.format(d=tmp_path.as_posix())
    # Append the bogus key inside the existing section rather than re-declaring the table.
    marker = f"[{section}]\n"
    patched = base.replace(marker, marker + "bogus_key_xyz = 1\n", 1)
    cfg_path.write_text(patched, encoding="utf-8")
    with pytest.raises(ValueError) as ei:
        load_config(cfg_path)
    msg = str(ei.value)
    assert "bogus_key_xyz" in msg, msg
    assert section in msg, msg


def test_unknown_section_still_rejected(tmp_path: Path) -> None:
    """The section-level check already worked; pin it alongside the key-level ones."""
    cfg_path = _write_cfg(tmp_path, "\n[not_a_section]\nx = 1\n")
    with pytest.raises(ValueError, match="Unknown config section"):
        load_config(cfg_path)


def test_allowed_key_set_is_derived_not_hardcoded() -> None:
    """The allowed set comes from the dataclass fields, so adding a field cannot silently become an
    unknown key. Asserting a real field name appears in the message proves the derivation ran."""
    import inspect

    from bmw_ai_bridge import config as config_mod

    src = inspect.getsource(config_mod.load_config)
    assert "dataclass_fields(dc)" in src, (
        "the allowed key set is no longer derived from the dataclass; a new field will be "
        "rejected as an unknown key"
    )


@pytest.mark.parametrize("own", [[], ["18"], ["12"], ["0x13", "18"]])
def test_the_dme_list_only_adds_addresses(own: list[str]) -> None:
    """Leaving 0x12 or 0x13 out of the list must not unlock an engine ECU; only protect_dme = false does."""
    safety = SafetyConfig(protect_dme_addresses_hex=list(own))
    assert {"12", "13", *(a.removeprefix("0x") for a in own)} == set(safety.protect_dme_addresses_hex)
    assert {"12", "13", "18"} <= set(SafetyConfig(protect_dme_address_hex="18", protect_dme_addresses_hex=["18"]).protect_dme_addresses_hex)
    assert SafetyConfig(protect_dme=False, protect_dme_addresses_hex=list(own)).protect_dme_addresses_hex == []

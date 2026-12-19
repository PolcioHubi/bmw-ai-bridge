from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from .constants import ALL_TAL_CATEGORIES, _unique_tag


def build_tal_filter_xml(
    *,
    exclude_ecus_hex: list[str] | None = None,
    include_ecus_hex: list[str] | None = None,
    coding_only: bool = False,
    allow_bl_update: bool = True,
    allow_sw_deploy: bool = True,
    allow_cd_deploy: bool = True,
    allow_iba_deploy: bool = True,
    allow_fsc_deploy: bool = False,
    allow_id_restore: bool = False,
    allow_id_backup: bool = True,
    allow_fsc_backup: bool = True,
    allow_ecu_activate: bool = True,
    allow_ecu_poll: bool = True,
    allow_hw_deinstall: bool = False,
    allow_hw_install: bool = False,
    allow_hdd_update: bool = False,
    allow_gateway_table_deploy: bool = False,
    allow_ecu_mirror_deploy: bool = False,
    allow_smac_transfer_start: bool = False,
    allow_smac_transfer_status: bool = False,
    allow_sfa_deploy: bool = False,
    include_sfa_deploy: bool = True,
    out_path: Path | None = None,
    exports_dir: Path | None = None,
) -> Path:
    """Generates a 100% XSD-valid E-Sys 23.10–26.10+ `talfilter.xml` per `xsd/psdz/talfilter.xsd`."""
    if not include_sfa_deploy and allow_sfa_deploy:
        raise ValueError("sfaDeploy category is not supported by E-Sys 23.10–24.04 talfilter.xsd")
    categories = (
        ALL_TAL_CATEGORIES
        if include_sfa_deploy
        else tuple(tag for tag in ALL_TAL_CATEGORIES if tag != "sfaDeploy")
    )
    root = ET.Element("talfilter")
    all_ecu = ET.SubElement(root, "allEcu")

    def _parse_addr(raw_hex: str) -> int:
        dec = int(raw_hex.strip().lower().removeprefix("0x"), 16)
        if dec < 0 or dec > 0xFF:
            raise ValueError(f"ECU diagnostic address '{raw_hex}' out of valid 0x00..0xFF range")
        return dec

    raw_excl = [str(h) for h in (exclude_ecus_hex or []) if str(h).strip()]
    raw_incl = [str(h) for h in (include_ecus_hex or []) if str(h).strip()]
    if include_ecus_hex is not None and not raw_incl:
        raise ValueError("include_ecus_hex was explicitly provided but contains no valid ECU diagnostic addresses (refusing to fall back to allEcu).")
    excluded_set = {_parse_addr(h) for h in raw_excl}
    included_set = {_parse_addr(h) for h in raw_incl} - excluded_set
    if include_ecus_hex is not None and not included_set:
        raise ValueError("include_ecus_hex became empty after applying exclude_ecus_hex (refusing to emit empty/allEcu TAL filter).")
    default_off = bool(raw_incl)

    def set_all_blocked(parent: ET.Element) -> None:
        for tag in categories:
            el = ET.SubElement(parent, tag)
            el.set("action", "mustNotBeTreated")

    def set_coding_only(parent: ET.Element, *, cd_action: str) -> None:
        for tag in categories:
            el = ET.SubElement(parent, tag)
            el.set("action", cd_action if tag == "cdDeploy" else "mustNotBeTreated")

    def set_flash_profile(parent: ET.Element) -> None:
        overrides = {
            "blUpdate": "allowedToBeTreated" if allow_bl_update else "mustNotBeTreated",
            "swDeploy": "allowedToBeTreated" if allow_sw_deploy else "mustNotBeTreated",
            "cdDeploy": "allowedToBeTreated" if allow_cd_deploy else "mustNotBeTreated",
            "ibaDeploy": "allowedToBeTreated" if allow_iba_deploy else "mustNotBeTreated",
            "fscDeploy": "allowedToBeTreated" if allow_fsc_deploy else "mustNotBeTreated",
            "idBackup": "allowedToBeTreated" if allow_id_backup else "mustNotBeTreated",
            "idRestore": "allowedToBeTreated" if allow_id_restore else "mustNotBeTreated",
            "fscBackup": "allowedToBeTreated" if allow_fsc_backup else "mustNotBeTreated",
            "ecuActivate": "allowedToBeTreated" if allow_ecu_activate else "mustNotBeTreated",
            "ecuPoll": "allowedToBeTreated" if allow_ecu_poll else "mustNotBeTreated",
            "hwDeinstall": "allowedToBeTreated" if allow_hw_deinstall else "mustNotBeTreated",
            "hwInstall": "allowedToBeTreated" if allow_hw_install else "mustNotBeTreated",
            "hddUpdate": "allowedToBeTreated" if allow_hdd_update else "mustNotBeTreated",
            "gatewayTableDeploy": "allowedToBeTreated" if allow_gateway_table_deploy else "mustNotBeTreated",
            "ecuMirrorDeploy": "allowedToBeTreated" if allow_ecu_mirror_deploy else "mustNotBeTreated",
            "smacTransferStart": "allowedToBeTreated" if allow_smac_transfer_start else "mustNotBeTreated",
            "smacTransferStatus": "allowedToBeTreated" if allow_smac_transfer_status else "mustNotBeTreated",
            "sfaDeploy": "allowedToBeTreated" if allow_sfa_deploy else "mustNotBeTreated",
        }
        for tag in categories:
            el = ET.SubElement(parent, tag)
            el.set("action", overrides.get(tag, "mustNotBeTreated"))

    if default_off:
        set_all_blocked(all_ecu)
    elif coding_only:
        set_coding_only(all_ecu, cd_action="allowedToBeTreated")
    else:
        set_flash_profile(all_ecu)

    for dec in sorted(included_set):
        ef = ET.SubElement(root, "ecuFilter")
        adr = ET.SubElement(ef, "diagAdr")
        adr.text = str(dec)
        st = ET.SubElement(ef, "setting")
        if coding_only:
            set_coding_only(st, cd_action="mustBeTreated")
        else:
            set_flash_profile(st)

    for dec in sorted(excluded_set):
        ef = ET.SubElement(root, "ecuFilter")
        adr = ET.SubElement(ef, "diagAdr")
        adr.text = str(dec)
        st = ET.SubElement(ef, "setting")
        set_all_blocked(st)

    if out_path is not None:
        target = out_path
    elif exports_dir is not None:
        target = exports_dir / f"TALFilter_{_unique_tag()}.xml"
    else:
        raise ValueError("build_tal_filter_xml requires either out_path or exports_dir")
    target.parent.mkdir(parents=True, exist_ok=True)
    tree = ET.ElementTree(root)
    ET.indent(tree, space="  ")
    tree.write(target, encoding="utf-8", xml_declaration=True)
    return target

Drop standard BMW E-Sys XML cheat sheets (TokenMaster Launcher / BimmerUtility / Almaretto / PacketPilot format, e.g. FDLCodes.xml, Almaretto.xml) into this folder.

Format supported:
<FDL>
  <cafd id="000017BE" name="BDC_01" author="Custom" series="F048,F056">
    <code description="Example coding tweak">
      <group id="3020">
        <function start="9" end="9" comment="TCM_LOGIC_R_OFF_DOOR" mask="00000001b">01</function>
      </group>
    </code>
  </cafd>
</FDL>

Tips:
- Entries with numeric hex values (e.g. "01", "32", "00, 01", "werte=01") + start/end/mask work even on trimmed PSdZData CAFDs.
- Browse loaded cheatsheets via MCP: esys_fdl_patch_ncd(list_cheatsheets=True) or search_cheatsheets="mirror".
- Apply via MCP: esys_fdl_patch_ncd(caf_id="cafd_000017be.caf.xxx_xxx_xxx", cheat_id="...", ncd_file_path="...").

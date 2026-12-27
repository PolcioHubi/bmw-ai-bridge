"""Shared Annotated Pydantic Field parameter types for MCP tool JSON schemas."""

from __future__ import annotations

from typing import Annotated

from pydantic import Field

from ..config import MAX_STATIONARY_SPEED_KMH

_STATIONARY_KMH_LABEL = f"{MAX_STATIONARY_SPEED_KMH:g}"

# Vehicle identity & transport
VinParam = Annotated[str, Field(description="17-char ISO 3779 BMW/MINI/RR VIN (A-H/J-N/P/R-Z/0-9, ECE/RoW & US supported; empty = active connected vehicle).")]
VinReqParam = Annotated[str, Field(description="17-char ISO 3779 BMW/MINI/RR VIN (A-H/J-N/P/R-Z/0-9, ECE/RoW & US supported).")]
InterfaceParam = Annotated[str, Field(description="Transport interface: 'ENET', 'ICOM', or 'DCAN'/'STD:OBD'.")]
EnetIpParam = Annotated[str, Field(description="Vehicle ENET/ICOM IPv4 address (empty = auto-discover/active).")]
ComPortParam = Annotated[str, Field(description="FTDI K+DCAN serial port (e.g. 'COM4'; empty = auto-detect).")]
SeriesHintParam = Annotated[str, Field(description="Optional BMW chassis/series hint (e.g. 'F48', 'G20', 'E90').")]

# SafetyGate & two-step execution
DryRunParam = Annotated[bool, Field(description="Preview plan & return plan_hash without writing to vehicle.")]
DryRunOptParam = Annotated[bool | None, Field(description="Override dry-run mode (None = True for mutating jobs, False for read-only).")]
ConfirmPlanHashParam = Annotated[str, Field(description="One-time plan_hash from dry_run=True required for dry_run=False.")]
VoltageParam = Annotated[float | None, Field(description="Optional KL30 voltage (V); live trusted reading from vehicle_connect is preferred.")]
RpmParam = Annotated[float | None, Field(description="Optional engine RPM; live trusted reading from vehicle_connect is preferred.")]
SpeedParam = Annotated[float | None, Field(description=f"Optional vehicle speed (km/h); must be {_STATIONARY_KMH_LABEL} for mutating ops.")]
AllowDmeFlashParam = Annotated[bool, Field(description="Explicit override to unlock DME 0x12/0x13 write protection (default False).")]
AllowEngineRunningParam = Annotated[bool, Field(description="Allow approved engine-running service routines (default False).")]
ConfirmStationaryParam = Annotated[bool, Field(description="Operator confirms vehicle is parked (P/N) with parking brake engaged.")]
UseServerParam = Annotated[bool, Field(description="Route E-Sys batch command through persistent E-Sys batch server.")]

# Common E-Sys / PSdZ / FA / SVT / TAL / ECU paths & identifiers
FaXmlPathParam = Annotated[str, Field(description="Path to Vehicle Order FA XML file.")]
SvtXmlPathParam = Annotated[str, Field(description="Path to SVT_ist (or SVT) XML file.")]
SvtSollXmlPathParam = Annotated[str, Field(description="Path to target SVT_soll XML file.")]
TalXmlPathParam = Annotated[str, Field(description="Path to TAL XML file.")]
ProjectParam = Annotated[str, Field(description="PSdZData project name (empty = auto-resolve from series/FA).")]
VehicleInfoParam = Annotated[str, Field(description="PSdZData vehicleInfo target (e.g. 'F056', 'S18A'; empty = auto).")]
EcuDiagHexParam = Annotated[str, Field(description="ECU diagnostic address in hex (e.g. '0x40', '0x12').")]
DiagAddrsParam = Annotated[list[str] | None, Field(description="Optional list of ECU hex addresses to filter (e.g. ['0x40', '0x63']).")]
NcdFilePathParam = Annotated[str, Field(description="Path to input .ncd coding data file.")]
OutFileParam = Annotated[str, Field(description="Optional output file path (empty = auto-generated under data/exports).")]
CafIdParam = Annotated[str, Field(description="CAFD SGBMID (e.g. 'cafd_000017be-062_010_112' or '000017BE').")]
BtldParam = Annotated[str, Field(description="ECU bootloader SGBMID (e.g. 'btld_00002418-061_010_010') for NCD signing.")]

# Common query / paging / timing
QueryParam = Annotated[str, Field(description="Search query string.")]
LimitParam = Annotated[int, Field(description="Maximum number of results to return.")]
TimeoutMsParam = Annotated[int, Field(description="Operation timeout in milliseconds.")]
LanguageParam = Annotated[str, Field(description="Preferred language code (e.g. 'en-GB', 'de-DE', 'pl-PL').")]
SgbdParam = Annotated[str, Field(description="EDIABAS SGBD `.prg` or `.grp` name (e.g. 'bdc', 'g_cas', 'dme_bx8').")]

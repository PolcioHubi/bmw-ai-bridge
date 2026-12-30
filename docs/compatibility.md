# Compatibility

This page helps you to decide whether BMW AI Bridge will work with your car, your interface and your versions of the BMW programs.

[Back to the README](../README.md) | [Polski](pl/compatibility.md)

The tables use these words:

- Real car: tried on the author's car.
- PC only: built and run against this version on a computer, without a car.
- User report: somebody else reported that it works.
- Not tried: should work, nobody has confirmed it.
- Not supported: does not work.

## What was tried on a real car

One car: a BMW X1 F48 (xDrive28i) over ENET, with E-Sys 25.10, PSdZData 4.62.12, ISTA+ 4.62.11 and EDIABAS 7.7.3.

These things worked on it:

- connecting and reading the VIN, voltage, engine speed and gear,
- the health report, live data while driving and the pre-purchase audit,
- reading the vehicle order, I-Step and control unit list through E-Sys,
- a full backup with coding files,
- previews of coding, and the refusal to write when the battery was below 12.2 V.

Writing was never tried on a real car. That covers coding, flashing and writing the vehicle order. If you do it, you are the first.

The program also knows other BMW, MINI, Rolls-Royce and BMW Motorrad series. None of them has been tried on a real car.

## E-Sys

| Version | Status | What to know |
|---|---|---|
| 25.10 | Real car | Reference version |
| 26.10.01 | PC only | Needs JDK 17 or newer |
| 24.04.00 | PC only | |
| 23.10.00 | PC only | |
| 22.06 and other 22.x | PC only, user report | Newer security functions are missing |
| 3.27 to 3.40 | Not supported | ISTA+, EDIABAS, live data, the Cockpit and the offline CAFD tables still work |

If your E-Sys version lacks a command, the tool says so and does not run it.

Secure Coding 2.0 (NCD 2.0) does not work in any version. These control units accept only coding data signed online by BMW.

## ISTA+ and EDIABAS

| Version | Status | What to know |
|---|---|---|
| ISTA+ 4.62.11 with EDIABAS 7.7.3 | Real car | Reference version, 64-bit |
| ISTA+ 4.57.21 | User report | `doctor` finds no problem in one workshop |
| ISTA+ 4.57.30 to 4.61.40 | Not tried | Same 64-bit generation as the reference |
| ISTA+ 4.39.20 Standalone with EDIABAS 7.3.0 | PC only | 32-bit. `setup.ps1` detects this and builds a 32-bit worker |

ISTA+ does not record in its report which test module ran or how it ended. A run through ISTA that changes the car therefore ends with an unknown result and a locked bus, even if it went well. [Safety](safety.md#when-the-bus-is-locked) explains what to do then.

## PSdZData

The reference is 4.62.12. The Lite version is enough for coding. Flashing needs the Full version.

## Interfaces

| Interface | Status | What it can do |
|---|---|---|
| ENET cable | Real car | Everything, including E-Sys |
| ICOM | Not tried on a car | EDIABAS, ISTA+ and E-Sys |
| USB K+DCAN cable | Not tried on a car | EDIABAS only. E-Sys cannot use it |

## Control units with missing values

A write needs a measured engine speed and a gear position. Some control units do not offer these values under any name the program asks for. This list was checked against the EDIABAS files of ISTA+ 4.62.11. It is not complete. The names are those in the answer of `vehicle_connect`.

- Engine speed is not available from MS_S65, MSS60 and N73H_R0, nor from the electric motor controllers EDME82, EDMEI1 and EDMEM12. If the car has no other source for it, all writes are refused, including clearing faults.
- Gear position is not available from GSB233, DKG_10 and DKG_90. For coding and flashing you can confirm by hand that the car stands in P or N with the parking brake on. Functions of the brakes, steering, gearbox, airbag and body computers stay blocked.
- Mileage stored in the gearbox is not available from GSB233, DKG_10, DKG_90, GSAW01, GSMA02PL, GSMA02PU and GSMA02QZ. The pre-purchase audit then compares fewer sources and says so.

## What you need to build it

`setup.ps1` builds two small helper programs against your own BMW installation.

| Component | Requirement |
|---|---|
| Windows | 10 or 11, 64-bit |
| Python | 3.11 or newer, 64-bit |
| JDK | 11 or newer, for E-Sys 26.10 17 or newer |
| .NET | SDK 8 or 9 and the .NET Framework 4.8 Developer Pack |
| BMW software | Your own E-Sys, PSdZData, ISTA+ and EDIABAS |

If E-Sys is missing, the ISTA+ and EDIABAS part still works, and the other way round.

## Report your version

A report from another car or version helps more than anything else. Open a [version support issue](https://github.com/PolcioHubi/bmw-ai-bridge/issues/new?template=version_support.md) and add the error as text and the `compat_report.txt` that the template describes. Remove your VIN from the text. Do not attach BMW files (`.jar`, `.dll`, `.exe`, `.sqlite`).

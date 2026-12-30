# Safety

This page explains what has to be true before BMW AI Bridge writes to a car, what happens during a write, and what the checks cannot protect you from.

[Back to the README](../README.md) | [Polski](pl/safety.md)

Writing was never tried on a real car. The rules below are in the code and in its tests. They have not been proven by a real write.

## What must be true before a write

These rules apply to every write:

- You saw a preview and confirmed exactly that preview.
- The program itself has just measured the battery voltage, engine speed, road speed and gear position. Values typed in by you or the assistant do not count.
- The battery is at or below 15.8 V and above the minimum in the table.
- The engine is off (0 rpm). A few service procedures need a running engine. They have their own allowed speed range.
- The car stands still (0 km/h) in P or N.
- The VIN is the same in the car, in the preview and in the backup.
- No other BMW program that may use the car is running: ISTA+, E-Sys, Tool32, INPA, WinKFP or NCS Expert.
- The bus is not locked by an earlier operation.

The rest depends on the operation:

| Operation | Minimum voltage | Measured at most | Backup |
|---|---|---|---|
| Clear faults | 10.5 V | 15 s ago | None |
| Service function | 12.2 V | 15 s ago | None |
| Coding | 12.2 V | 15 s ago | FA, SVT and the original NCD of each control unit you code |
| Activation codes (FSC) | 12.2 V | 15 s ago | Any verified backup of the car |
| Flashing, writing the vehicle order, security functions | 13.2 V | 10 s ago | FA and SVT |

A backup counts for 168 hours (7 days). It must have been made by this program on this computer, and all its files must be unchanged. The signing key is in the `data` folder, so keep that folder together.

If the road speed or gear cannot be measured, you can confirm by hand that the car stands in P or N with the parking brake on. This is enough for coding and flashing. For functions of the brakes, steering, gearbox, airbag and body computers and for restarting control units, the values must be measured and you must confirm as well. A car without an automatic gearbox needs no gear reading if a speed of 0 km/h was measured. Two contradicting gear readings always stop the write.

### Engine control units

The engine control units at addresses `0x12` and `0x13` are locked for coding, flashing, activation codes, security functions and service functions. Engine controllers found under another name are locked too. Two things are allowed without unlocking: registering a new battery and clearing faults.

## What happens step by step

1. The assistant connects to the car and makes a backup.
2. It calls the write tool. Without `dry_run=false` the tool only makes a preview: what will change, which checks pass and which fail.
3. If all checks pass, the preview comes with a confirmation code (`plan_hash`). The code works once, for 15 minutes, and only until the server restarts.
4. You read the preview and say yes or no.
5. The assistant connects again to refresh the measurements, then calls the tool with `dry_run=false` and the code.
6. The program reserves the bus, checks everything again and compares the files with those in the preview. If a file, a parameter or the VIN is different, it stops.
7. The write runs. No other tool and no Cockpit reading can use the bus during that time.
8. After coding, the program reads the coding data back and compares it.
9. The result goes into the log in `data/audit`. If it is unclear, the bus is locked.

The program does not repeat a failed write and does not restore a backup by itself.

If a flash started through the E-Sys server has to be stopped, `esys_ecu_advanced` has the command `server_abort_tal`. It skips the measurements but still needs a preview and its code. E-Sys may keep writing for a while after it, so check the control units afterwards.

## When the bus is locked

A locked bus means that the program does not know how the last operation ended. The control unit may have received everything, a part or nothing. Typical reasons are a lost connection, no answer from a control unit, a crashed server, or a run through ISTA+, which does not report its result.

While the lock is on, this program does not talk to the car at all, not even to read. The lock survives a restart of the server and of the computer. It is stored in `%PROGRAMDATA%\bmw-ai-bridge\bus_state.json`. Do not delete this file to get rid of the lock.

To release it:

1. Do not repeat the operation. Leave the charger connected and do not switch the ignition off while something may still be writing.
2. Ask the assistant for the bus status: `vehicle_safety_preflight` with `action="bus_status"`. It shows the operation that caused the lock.
3. Wait until that process has ended. The program does not kill a running write.
4. Check the control unit with ISTA+ or E-Sys: does it answer, which software and coding does it have, which faults are stored?
5. Close ISTA+ and E-Sys.
6. Tell the assistant that you checked the car and want to release the lock: `vehicle_safety_preflight` with `action="clear_unresolved_bus_state"` and `operator_verified_ecu_state=true`.

If a BMW process is still running, the release is refused and the answer names the process. The program cannot tell whether you really checked the car. It takes your word for it.

An open connection of the E-Sys server also keeps the bus busy, but this is not an error. Close it with `esys_ecu_advanced` and `server_close`.

## What the checks cannot protect you from

- A wrong decision. The checks do not know whether a coding value makes sense for your car.
- A battery that fails during the write. The voltage is measured before the write, not during it. Use a stabilised power supply, 40 to 50 A or more for flashing.
- A cable, network or computer that fails during the write. Turn off sleep mode and Windows updates.
- Loss of software in a control unit. The backup holds the vehicle order, the control unit list and coding data. It does not hold the software of the control units, so it cannot undo a flash.
- Coding inside a flash. A TAL that also codes control units does not require their original NCD files in the backup. Make a backup with coding files yourself (`include_ncds=true`).
- A vehicle order that was written wrongly. After writing the FA the program does not read it back. Read it again with `esys_read_vcm`.
- Wrong community data. Names from OpenCAFDMap and cheat sheets come from other owners and can be wrong for your version.
- Other programs. The lock covers BMW AI Bridge only. It detects the BMW programs named above, not every tool that can use the cable.

## Change the limits

The limits are in `config/bridge.toml`, section `[safety]`. Restart the MCP client after a change, because the file is read at start. The resource `bmw://config/safety` shows the limits in force.

| Setting | Default | Allowed |
|---|---|---|
| `min_voltage_coding_v` | 12.2 | 12.2 to 15.8 |
| `min_voltage_flash_v` | 13.2 | 13.2 to 15.8, not below the coding value |
| `telemetry_max_age_seconds` | 15 | 0.5 to 30. Flashing and security functions never accept more than 10 |
| `backup_max_age_hours` | 168 | 1 or more |
| `protect_dme` | true | false unlocks the engine control units for every call |
| `protect_dme_addresses_hex` | `["12", "13"]` | Add other addresses to lock them too. 12 and 13 stay locked even if you leave them out |
| `require_golden_backup` | true | false allows writes without a backup |
| `require_engine_off` | true | false allows writes with a running engine |
| `require_measured_telemetry_for_live_writes` | true | false accepts typed values |
| `block_writes_on_external_bus_holders` | true | false allows writes while another BMW program runs |

You can raise the voltage limits but not lower them below the defaults. The preview cannot be turned off: the program does not start with `default_dry_run = false`.

To unlock an engine control unit for one operation only, tell the assistant so. It then sets `allow_dme_flash=true` for that call. This is better than `protect_dme = false`, which stays in force until you change it back.

Every `false` in this table removes a protection. There is no need to set any of them for reading or for previews.

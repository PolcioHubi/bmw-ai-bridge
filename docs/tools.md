# Tools

This page lists everything an AI assistant can call through BMW AI Bridge and says what each call touches.

[Back to the README](../README.md) | [Polski](pl/tools.md)

You do not call these tools yourself. You ask the assistant a question and it picks the tools. The list helps you to see what it can do and what it is about to do.

The last column of the tables uses four labels:

- PC, read: reads files and databases on this computer.
- PC, write: also creates or changes files or settings on this computer.
- Car, read: asks the car for data and changes nothing in it.
- Can change the car: can write to control units, start functions in them or clear their memory.

A tool that can change the car makes a preview by default. The real run needs a second call with the confirmation code of that preview. [Safety](safety.md) describes the rules.

Your MCP client may ask for permission more often than this list suggests. It sees one label per tool, and that label describes the strongest thing the tool can do.

## Set up and connect

| Tool | What it does | Touches |
|---|---|---|
| `bridge_doctor` | Checks E-Sys, PSdZData, ISTA+, EDIABAS, the workers, running BMW programs and the state of the bus. | PC, read |
| `bridge_setup` | Sets the ISTA+ programming options and the interface (ENET, ICOM or D-CAN), and can link PSdZData into ISTA. | PC, write |
| `vehicle_discover_enet` | Looks for a car on the network and lists USB K+DCAN cables. | Car, read |
| `vehicle_connect` | Connects and reads the VIN, battery voltage, engine speed, road speed and gear position. | Car, read |

## Check the car and find a fault

| Tool | What it does | Touches |
|---|---|---|
| `vehicle_health_report` | Reads faults from all control units, plus battery, service and engine data, and saves a report. | Car, read; PC, write |
| `vehicle_pre_purchase_audit` | Checks a used car: VIN and mileage in several control units, crash data, programming counters, battery history. Saves a report. | Car, read; PC, write |
| `ista_vehicle_test` | Scans the control units and their fault memories. | Car, read |
| `ediabas_live_telemetry` | Samples live values such as temperatures, pressures and voltages, and saves them unless told not to. | Car, read; PC, write |
| `ista_vin_decode` | Decodes a VIN without a car. | PC, read |
| `ista_fault_lookup` | Explains a fault code from ISTA+, the EDIABAS files and OpenCAFDMap. | PC, read |
| `ista_calculate_test_plan` | Finds the documents and ISTA test modules that belong to a set of fault codes. | PC, read |
| `ediabas_clear_faults` | Reads the fault memory, clears it and reads it again. | Can change the car |

## Repair information from ISTA+

| Tool | What it does | Touches |
|---|---|---|
| `ista_search_documents` | Searches repair instructions, wiring, technical data and other ISTA+ documents. | PC, read |
| `ista_get_document` | Opens one document and can export its text, drawings and pictures. | PC, write |
| `ista_wiring_diagram` | Finds wiring diagrams, pin assignments and connector views, and can export a diagram. | PC, write |
| `ista_component_lookup` | Collects what ISTA+ knows about a component, connector or fuse, and can highlight it in a diagram. | PC, write |
| `ista_torques_and_specs` | Finds tightening torques, fluids and filling capacities. | PC, read |

## Service functions and EDIABAS jobs

| Tool | What it does | Touches |
|---|---|---|
| `ista_service_functions_list` | Lists the installed ISTA+ test modules (ABL) and the service procedures that this program can run. | PC, read |
| `ista_abl_session` | Inspects ISTA+ test modules, runs service procedures such as battery registration, and restarts control units. | Can change the car |
| `ista_test_automation_workflow` | Builds ISTA TestAutomation jobs, runs those that only read, and reads their reports. It refuses to run a job that changes the car. | Car, read; PC, write |
| `ediabas_sgbd_catalog` | Searches the installed EDIABAS files (`.prg`, `.grp`) and lists their jobs. | PC, read |
| `ediabas_sgbd_inspect_deep` | Shows the arguments, results and tables of an EDIABAS file, like Tool32. | PC, read |
| `ediabas_run_job` | Runs one EDIABAS job. Jobs that only read run at once, all others need the preview. | Can change the car |

ISTA's automation cannot start any test module you name, so `ista_abl_session` can inspect far more modules than it can run. The procedures it can run are the ones `ista_service_functions_list` shows as service procedures.

## Prepare coding

| Tool | What it does | Touches |
|---|---|---|
| `esys_cafd_inspect_search` | Searches and decodes CAFD and NCD files, with readable parameter names from OpenCAFDMap. Can also read the current NCD from the car. | Car, read; PC, write |
| `esys_fdl_patch_ncd` | Changes coding values in an NCD file on this computer, by hand or from a cheat sheet. Never connects to the car. | PC, write |
| `esys_diff_compare` | Compares two NCD, FA or SVT files, or shows what a TAL would do. | PC, read |
| `esys_coding_plan_diff` | Shows which coding values would change with a different vehicle order (FA). | PC, read |
| `esys_kis_explorer` | Looks up I-Steps, software units and matching CAFDs in PSdZData. One action asks the car for the state of its control units. | PC, read; Car, read |
| `esys_svt_tal_calculate` | Calculates the target state (SVT) and the task list (TAL) for coding or flashing. Can also back up and restore individual data (IDR) of control units. | PC, write; can change the car |
| `ista_measures_plan` | Calculates a programming plan and saves it as XML. | PC, write |

## Back up and check before a write

| Tool | What it does | Touches |
|---|---|---|
| `vehicle_snapshot_backup` | Saves the vehicle order (FA), the list of control units (SVT) and, on request, the coding files (NCD). | Car, read; PC, write |
| `vehicle_backups_manage` | Lists and verifies backups and writes out the steps to go back to one. | PC, read |
| `vehicle_safety_preflight` | Shows whether a write would be allowed now and why not. Also cancels plans and releases a locked bus. | PC, write |

## Write to the car

| Tool | What it does | Touches |
|---|---|---|
| `esys_read_vcm` | Reads the vehicle order, I-Step and SVT from the car. Can also write them. | Can change the car |
| `esys_fa_edit` | Edits the vehicle order in a file and can write it to the car. | Can change the car |
| `esys_coding_execute` | Codes a control unit from the vehicle order or from an NCD file. | Can change the car |
| `esys_tal_execute` | Runs a TAL, which includes flashing control units. | Can change the car |
| `esys_fsc_swt` | Shows and manages activation codes (FSC). | Can change the car |
| `esys_secure_diagnostics` | Shows security states, certificates and tokens. A few guarded actions change them. | Can change the car |
| `esys_ecu_advanced` | Runs other E-Sys batch commands and controls the E-Sys batch server. | Can change the car |

Nobody has yet written to a real car with this program. See [Compatibility](compatibility.md#what-was-tried-on-a-real-car).

## Resources

Resources are read-only pages that a client can load without calling a tool.

| Address | Content |
|---|---|
| `bmw://status/health` | State of the BMW programs, the workers and the disk |
| `bmw://status/bus` | Who uses the bus, the last measured values and running BMW programs |
| `bmw://config/safety` | The safety limits in force |
| `bmw://vehicle/platforms` | Known model series, their control units and the installed PSdZData |
| `bmw://vehicle/presets` | Service procedures, live data sets, coding presets and cheat sheets |
| `bmw://vehicle/f48/ecus` | Control units of the BMW X1 F48 |
| `bmw://vehicle/f48/presets` | Procedures and presets for the F48 |
| `bmw://esys/batch-catalog` | E-Sys batch commands and exit codes |
| `bmw://audit/recent` | The latest entries of the audit log |
| `bmw://backups/{vin}` | Backups of one car |

## Prompts

Prompts are ready-made task descriptions. Many clients show them as commands. Some names contain a model, but the instructions are not limited to it.

| Prompt | Task |
|---|---|
| `f48_full_diagnostics` | Connect, read all faults and turn them into an action plan |
| `safe_fdl_coding` | Change single coding values, from the backup to the confirmed write |
| `retrofit_vo_coding` | Add or remove options in the vehicle order and code the affected control units |
| `battery_replacement_f48` | Register a new 12 V battery |
| `aisin_atf_and_haldex_service_f48` | Change the fluid of the gearbox and the all-wheel drive |
| `fault_root_cause_analysis` | Investigate fault codes with ISTA+ documents, wiring diagrams and torques |

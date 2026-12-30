<p align="right"><strong>English</strong> | <a href="README.pl.md">Polski</a></p>

# BMW AI Bridge

BMW AI Bridge lets an AI assistant such as Claude, Cursor or Codex work with the E-Sys, ISTA+ and EDIABAS you already have on your Windows PC. You ask in plain language, and the assistant looks things up in your own installation or reads them from the car.

It is for owners and workshops who already know E-Sys or ISTA. Reading was tested on one real car, a BMW X1 F48. Writing to a car (coding, flashing) has never been tried on a real one.

![The Cockpit web panel, listing the control units and the assistant's latest calls](docs/screenshots/cockpit-overview.png)

<sub>The Cockpit, the read-only web panel, with sample data.</sub>

## What you can ask

These three need no car, only the installed software:

> What does fault code 8041B6 mean?

You get the fault text from the control units that use this code, and the ISTA documents that mention it. Sources: the EDIABAS control unit files, your ISTA+ database and the bundled OpenCAFDMap fault list.

> How tight are the front brake caliper bolts on an F48, and do I need new ones?

You get the torque, the thread, a note if the bolts must be replaced, and the models the value applies to. Source: the tightening torque tables in your ISTA+ database, with the document number so you can check it.

> Which coding makes a MINI F56 remember the last start/stop setting?

You get the control unit, the CAFD number, the function name and the value to set. Source: the bundled community cheat sheets, with the author of the entry. These are other owners' notes, not BMW data.

With the car connected, the assistant can also read the fault memory of all control units, show live values, write a health report and save a backup of the coding. The full list is in [docs/tools.md](docs/tools.md).

## Install

You need Windows 10 or 11 (64-bit) and your own installed E-Sys with PSdZData, ISTA+ with EDIABAS, or both. With only one of them, only its half of the functions works. Install these first:

- [Git](https://git-scm.com/downloads) and [Python](https://www.python.org/downloads/) 3.11 or newer, 64-bit
- for E-Sys: a [JDK](https://adoptium.net/) 11 or newer (17 or newer for E-Sys 26.10)
- for ISTA+ and EDIABAS: the [.NET SDK](https://dotnet.microsoft.com/download) 8 or 9 and the [.NET Framework 4.8 Developer Pack](https://dotnet.microsoft.com/download/dotnet-framework/net48)

**1. Run the setup** in PowerShell:

```powershell
git clone https://github.com/PolcioHubi/bmw-ai-bridge.git
cd bmw-ai-bridge
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

The script looks for your BMW software and asks you to confirm three folders: E-Sys, PSdZData and ISTA+. Press Enter to accept a suggestion. It then builds two small helper programs against your installation, saves the paths in `config\bridge.toml` and checks the result. Your BMW software is not changed.

**2. Connect your AI client.** The setup ends by printing this block with your real paths. Paste it into the MCP settings of Claude Desktop (Settings > Developer > Edit Config) or Cursor (`.cursor\mcp.json`), then restart the client:

```json
{
  "mcpServers": {
    "bmw-ai-bridge": {
      "command": "C:\\path\\to\\bmw-ai-bridge\\.venv\\Scripts\\python.exe",
      "args": ["-X", "utf8", "-m", "bmw_ai_bridge.cli", "--config", "C:\\path\\to\\bmw-ai-bridge\\config\\bridge.toml", "serve"],
      "cwd": "C:\\path\\to\\bmw-ai-bridge"
    }
  }
}
```

In Claude Code, run this instead:

```powershell
claude mcp add bmw-ai-bridge --scope user -- "C:\path\to\bmw-ai-bridge\.venv\Scripts\python.exe" -X utf8 -m bmw_ai_bridge.cli --config "C:\path\to\bmw-ai-bridge\config\bridge.toml" serve
```

Other clients, Codex included, need the same command and arguments in their own MCP settings.

**3. Check that it works:**

```powershell
.\.venv\Scripts\bmw-ai-bridge.exe doctor
```

Look for `"healthy": true`. If it says `false`, the entries with `"severity": "error"` show what is missing; without E-Sys or without ISTA+ that is expected. Then ask your assistant: "What does fault code 8041B6 mean? Use bmw-ai-bridge."

There is also a read-only web panel, the BMW AI Bridge Cockpit, shown in the picture above. Start it with `.\.venv\Scripts\bmw-ai-bridge.exe ui --open`. It shows what the assistant is doing, lets you browse ISTA and the cheat sheets, and draws live values. More pictures: [live values](docs/screenshots/cockpit-telemetry.png), [cheat sheets](docs/screenshots/cockpit-esys-cheatsheets.png).

## What has been tested

- On a real car: finding and connecting to the car, reading faults and live values, the health report, backups and coding previews. One BMW X1 F48 over an ENET cable, with E-Sys 25.10 and ISTA+ 4.62.11.
- On a PC only: E-Sys 22.06, 23.10, 24.04 and 26.10, and the 32-bit ISTA+ 4.39.20.
- Never on a real car: any write (coding, flashing), and any other model. The program knows other BMW, MINI and Rolls-Royce models, but nobody has confirmed them on a car.

Details are in [docs/compatibility.md](docs/compatibility.md). If your version does not work, open a [version support issue](https://github.com/PolcioHubi/bmw-ai-bridge/issues/new?template=version_support.md). Reports from other cars are just as welcome.

## Safety

1. Every write to the car starts as a preview that changes nothing. The real run needs the code from exactly that preview, which works once and expires after 15 minutes.
2. Before coding or flashing, the bridge measures the car itself: at least 12.2 V for coding and 13.2 V for flashing, engine off, car standing still. Numbers typed in by you or the assistant do not count as a voltage or engine speed reading.
3. Coding and flashing need a verified backup of the same VIN, by default no older than 7 days.
4. Coding and flashing of the engine control units (addresses 12 and 13) are blocked unless you explicitly allow them.
5. Writes are refused while E-Sys, ISTA or Tool32 is open. If a write ends without a clear result, the bridge blocks further live work until you have checked the car.

The assistant passes the confirmation code itself, so keep the question "allow this tool?" switched on in your AI client and read the preview before you agree. Use a stabilised power supply for any write. The exact rules and exceptions are in [docs/safety.md](docs/safety.md).

The bridge runs on your PC, but the answers it gives, including the VIN, go to the AI service you use.

## More

- [All tools](docs/tools.md), [supported versions](docs/compatibility.md), [safety rules](docs/safety.md), [how it is built](docs/architecture.md)
- Bundled community data: [OpenCAFDMap](https://github.com/shamair28/OpenCAFDMap) (under [its own licence](data/opencafdmap/LICENSE)) and the E-Sys XML cheat sheets by Almaretto and contributors from the E-Sys Launcher, BimmerUtility and Bimmerpost communities. The authors' names are kept in the files.

## Licence and disclaimer

[PolyForm Noncommercial 1.0.0](LICENSE): free for private, educational and other non-commercial use. Independent BMW workshops can get free written permission to use it on customers' cars: [open an issue](https://github.com/PolcioHubi/bmw-ai-bridge/issues/new) with the name of your workshop. Reselling it or offering it as a paid service is not allowed.

This project is not affiliated with, endorsed by or supported by BMW AG. BMW, MINI, Rolls-Royce, ISTA and E-Sys are names of their respective owners. No BMW software or data is included; you need your own legal installation.

The software comes without any warranty. Coding and flashing can damage a control unit. You use it at your own risk.

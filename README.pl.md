<p align="right"><a href="README.md">English</a> | <strong>Polski</strong></p>

# bmw-ai-bridge

**Lokalny serwer MCP dla BMW E-Sys, PSdZData, ISTA+ i EDIABAS (Tool32) na Windows x64.**

`bmw-ai-bridge` łączy klientów AI zgodnych z MCP (**Claude Desktop, Cursor, Codex, Antigravity** itd.) bezpośrednio z Twoim lokalnym środowiskiem diagnostyczno-kodującym BMW. Zamiast ręcznie przeklejać kody błędów, pliki `.ncd`, momenty dokręcania czy schematy elektryczne, asystent może przeszukiwać Twoją lokalną bazę ISTA+, odczytywać topologię ECU i pliki CAFD, zbierać telemetrię na żywo, tworzyć zweryfikowane kopie zapasowe oraz przygotowywać plany kodowania i serwisu w trybie `dry_run` pod lokalnymi zabezpieczeniami.

W pakiecie jest również lokalny **Kokpit Web UI Zero-Write** (`http://127.0.0.1:8765`, PL / EN) do podglądu wywołań AI, przeglądania offline baz ISTA+/E-Sys oraz odczytu telemetrii tylko do odczytu.

- **Stack:** Python 3.11+ · worker Java 11 PSdZ · worker C# .NET 4.8 x64/x86 · Windows x64
- **Zakres:** 40 narzędzi MCP · 10 zasobów MCP · 6 promptów MCP · 287 testów automatycznych na zielono
- **Licencja:** [PolyForm Noncommercial 1.0.0](LICENSE) *(bezpłatna pisemna zgoda dla niezależnych warsztatów BMW na prośbę — patrz [Licencja](#licencja))*

---

## Stan testów na żywym aucie (Przeczytaj na start)

Projekt jest rozwijany i sprawdzany na prawdziwym samochodzie, **ale jak dotąd wyłącznie na moim własnym aucie**:

- **Zweryfikowane na żywym pojeździe (`BMW X1 F48 xDrive28i` — ENET / BN2020):**
  - Środowisko i połączenie: `bridge_doctor`, `vehicle_discover_enet`, `vehicle_connect`, `ista_vin_decode`
  - Diagnostyka i telemetria: `vehicle_health_report` (`19/19` ECU complete), `ediabas_live_telemetry` (`88/88` odczytów podczas jazdy across presetów), `vehicle_pre_purchase_audit`
  - E-Sys / PSdZ na żywo i backupy: `esys_read_vcm` (SVT `20/20` ECU, VIN, I-Step, FA), `vehicle_snapshot_backup` (`22× .ncd` + FA/SVT/FP/FSC/I-Step/DTC z manifestem SHA-256)
  - Operacje offline i dry-run: `esys_cafd_inspect_search`, `esys_fdl_patch_ncd` (CPS + podpisywanie BTLD), `esys_coding_plan_diff`, `esys_svt_tal_calculate`, `esys_coding_execute` (`dry_run=True` + żywa blokada SafetyGate `< 12.2 V`), `ista_calculate_test_plan` oraz Kokpit Web UI Zero-Write.
- **Czego jeszcze nie przetestowano wszędzie (uczciwie):**
  - Pierwszy zapis kodowania do ECU na żywo (`dry_run=False`) to kolejny krok — z podłączonym stabilizowanym zasilaczem warsztatowym.
  - Kod obsługuje **258 kodów nadwozi BMW / MINI / Rolls-Royce / Motorrad** (23 `mainseries` PSdZ) oraz **32 uniwersalne procedury EDIABAS `.grp`**, ale **fizycznie przetestowane było tylko F48**. Wiele niuansów konkretnych modeli i sterowników da się potwierdzić dopiero na innych samochodach.
  - **E-Sys `23.10.00`, `24.04.00`, `25.10` i `26.10.01`** oraz **ISTA+ `4.39.20` (x86) i `4.62.11` (x64)** zostały skompilowane i zweryfikowane w lokalnych symulacjach na żywo na prawdziwych binarkach/workerach na PC, natomiast testy fizycznie podłączone do auta odbywały się jak dotąd na zestawie bazowym (`E-Sys 25.10`, `PSdZData 4.62.12`, `ISTA+ 4.62.11`, `EDIABAS 7.7.3`).
- **Testy automatyczne:** `287/287` testów pytest na zielono, `ruff = 0`, `mypy = 0`, bajtkod Java 11 (`v55`), C# `.NET 4.8` (`Release` + `x64\Release` + `x86\Release`, `0` ostrzeżeń / `0` błędów), `go vet` czyste na Windows i Linux.

Jeśli uruchomisz `bmw-ai-bridge` na innej serii BMW lub innej wersji ISTA+/E-Sys i trafisz na problem, [załóż Issue na GitHubie](https://github.com/PolcioHubi/bmw-ai-bridge/issues) z logami — raporty z innych aut to najlepsza droga, żeby potwierdzić pełną zgodność.

---

## Co potrafi ten projekt

### E-Sys i PSdZData (Kodowanie, VO/FA, TAL, Backupy)

| Funkcja | Szczegóły | Główne narzędzia MCP |
|---|---|---|
| **Odczyt VCM i SVT** | Odczyt na żywo VIN, I-Step, FA i `SVT_ist` po ENET / ICOM + auto-wykrywanie | `esys_read_vcm`, `vehicle_discover_enet` |
| **Edycja FA / VO** | Dodawanie/usuwanie kodów SALAPA (`6CP`, `S06CPA` itd.), HO-Wort, Zeitkriterium, dekodowanie kryteriów FP offline i walidacja 1,15 mln okien produkcyjnych | `esys_fa_edit` |
| **Obliczanie SVT_soll i TAL** | Topologia docelowa, filtrowane generowanie TAL i inspekcja XML | `esys_svt_tal_calculate` |
| **Wyszukiwanie i odczyt CAFD** | 588 społecznościowych tabel **OpenCAFDMap** (+ wersjonowane mapy ECU) + **23 pliki Cheat Sheets XML** | `esys_cafd_inspect_search` |
| **Patchowanie FDL (Coding 1 / 2 / 3)** | Patchowanie `.ncd` (maski bitowe i nazwy symboliczne), CPS, fail-closed podpisywanie BTLD, `SubCVN` | `esys_fdl_patch_ncd` |
| **Diff i kodowanie z `dry_run`** | Porównania NCD / FA / SVT przed zapisem, kryptograficzny `plan_hash` i bramkowany zapis | `esys_coding_plan_diff`, `esys_diff_compare`, `esys_coding_execute` |
| **Flashowanie TAL** | Filtrowane wykonywanie TAL z blokadą DME `0x12`/`0x13` i progiem `>= 13.2 V` | `esys_tal_execute` |
| **Golden Backupy** | Pełne migawki FA + SVT + żywych `.ncd` z weryfikacją SHA-256 + HMAC | `vehicle_snapshot_backup`, `vehicle_backups_manage` |
| **Eksplorator KIS / ODX Offline** | Horyzonty I-Step, zależności SWE, podgląd ODX bez auta | `esys_kis_explorer` |
| **FSC / SWT i Secure Diagnostics** | Status SWT, Service 29, kontrola KDS, Programming Tokens, słownik SFA | `esys_fsc_swt`, `esys_secure_diagnostics`, `esys_ecu_advanced` |

*Uwaga: Secure Coding 2.0 (NCD 2.0) wymaga oficjalnego serwera podpisującego BMW online i nie działa offline.*

### ISTA+ i EDIABAS (Diagnostyka, Baza Wiedzy, Schematy, Tool32)

| Funkcja | Szczegóły | Główne narzędzia MCP |
|---|---|---|
| **Lokalna baza SQLite ISTA+** | Dwufazowe wyszukiwanie BM25 FTS5 po `xmlvalueprimitive` i `streamdataprimitive` | `ista_search_documents`, `ista_get_document` |
| **Wyszukiwarka DTC i Dekoder VIN** | Kody błędów hex/dec (ISTA+ KB + `.prg` + 90 tys. dwujęzycznych DTC EN/DE offline z OpenCAFDMap) + dekoder VIN ISO 3779 całej grupy BMW | `ista_fault_lookup`, `ista_vin_decode` |
| **Schematy elektryczne SVG (SSP)** | Wyszukiwanie, eksport i podświetlanie komponentów oraz pinów | `ista_wiring_diagram`, `ista_component_lookup` |
| **Momenty dokręcania i płyny** | Strukturalne wartości Nm / kąt / wymiana śrub oraz normy olejów i płynów | `ista_torques_and_specs` |
| **ISTA+ TestAutomation** | Test pojazdu, plan testów i plan środków + parser raportów XML/JSON/HTML | `ista_vehicle_test`, `ista_calculate_test_plan`, `ista_measures_plan`, `ista_test_automation_workflow` |
| **Funkcje serwisowe ABL** | Wyszukiwanie, inspekcja i uruchamianie z bazy 23 437 modułów ABL ISTA+ | `ista_service_functions_list`, `ista_abl_session` |
| **Natywny EDIABAS (`api64.dll` / `api32.dll`)** | Bezpośrednie joby po ENET, ICOM oraz D-CAN (`EdiabasLib` x64 lub natywne `OBD32.dll` x86) | `ediabas_run_job`, `ediabas_clear_faults` |
| **Offline Inspektor Tool32 BEST/2** | Podgląd plików `.prg` i `.grp` (joby, argumenty, wyniki, tabele) bez podpinania auta | `ediabas_sgbd_catalog`, `ediabas_sgbd_inspect_deep` |
| **Telemetria, Raport Zdrowia i Audyt Przedzakupowy** | Telemetria multi-ECU, raport zdrowia wszystkich ECU i audyt przedzakupowy (przebieg, liczniki flash, ACSM EDR, akumulator) | `ediabas_live_telemetry`, `vehicle_health_report`, `vehicle_pre_purchase_audit` |

---

## Jak to działa (Architektura)

```mermaid
flowchart LR
    AI["Klient AI<br/>Claude / Cursor / Codex / Antigravity"] <-->|MCP stdio| MCP["Serwer MCP (Python)<br/>40 Narzędzi · 10 Zasobów · 6 Promptów"]
    UI["Kokpit Web UI Zero-Write<br/>127.0.0.1:8765 (PL / EN)"] -.->|SSE Tylko Odczyt| MCP

    subgraph Guard["Lokalna warstwa bezpieczeństwa i arbitrażu"]
        SG["SafetyGate<br/>Napięcie · RPM=0 · 0 km/h<br/>Blokada DME · Golden Backup · plan_hash"]
        ARB["VehicleBusArbiter<br/>Mutex OS · Wykrywanie aplikacji BMW<br/>Zatrzask fail-closed UNKNOWN"]
    end

    MCP --> Guard
    Guard --> JAVA["Worker Java 11 PSdZ<br/>10 Serwisów (E-Sys + PSdZData)"]
    Guard --> DOTNET["Worker C# .NET 4.8 x64/x86<br/>15 Modułów (ISTA+ · EDIABAS · ConWoy)<br/>HMAC-SHA256 WorkerSafetyGuard"]
    MCP --> KB["Lokalna Baza Wiedzy<br/>ISTA+ SQLite FTS5 · OpenCAFDMap<br/>23 pliki Cheat Sheets XML"]

    JAVA <-->|ENET / ICOM| CAR["BMW / MINI / RR"]
    DOTNET <-->|ENET / ICOM / D-CAN| CAR
```

### Modułowa architektura SRP (v0.3.0)

W wersji `v0.3.0` dawne monolity (`server.py` > 13 tys. linii i `EsysPsdzWorker.java` > 10 tys. linii) zostały całkowicie rozbite zgodnie z **Zasadą Jednej Odpowiedzialności (SRP)** — **136 plików produkcyjnych, 0 plików powyżej 1 800 linii**:

```text
src/bmw_ai_bridge/
├── server.py               # Cienka fasada wejściowa MCP (222 linie)
├── tools/                  # 11 modułów narzędzi MCP (setup, safety, health, ediabas, esys_*, ista_*)
├── server_helpers/         # Wspólny kontekst serwera, ekstrakcja telemetrii, walidatory
├── safety/                 # SafetyGate, BackupVerifier (SHA-256 + HMAC), walidatory
├── arbiter/                # VehicleBusArbiter, wieloprocesowy mutex OS, wykrywanie aplikacji BMW
├── orchestrator/           # Dwuetapowy silnik dry-run/confirm oraz migawki plików
├── mcp_helpers/            # Obserwator narzędzi, klasyfikatory TestAutomation i EDIABAS, odpowiedzi
├── clients/
│   ├── esys/               # Klient E-Sys batch, filtry TAL, walidacja XSD
│   ├── esys_java_client.py # Stały klient NDJSON dla workera Java 11
│   ├── ista/               # Stały klient NDJSON dla workera C# .NET 4.8 (ENET + D-CAN)
│   └── ista_kb/            # Offline ISTA+ SQLite FTS5, parsery XML/SVG, dekoder VIN
├── opencafdmap/            # Un-trimming CAFD, 90 tys. DTC offline, okna produkcyjne FA i dekoder FP
├── cheatsheets/            # Katalog, parser i walidator Cheat Sheets XML
├── diagnostics/            # Deterministyczny silnik werdyktów zdrowia i audytu
└── ui/ + ui_static/        # Backend Kokpitu Zero-Write (9 modułów) + moduły JS/CSS pod ścisłym CSP

workers/
├── esys-java/              # 10 serwisów Java 11 PSdZ (kompilowanych lokalnie pod Twój E-Sys)
└── ista-dotnet/            # 15 plików C# .NET 4.8 (Safety/, Ediabas/, Ista/, Db/, Program.cs)
```

---

## Model bezpieczeństwa

Każda operacja zapisująca cokolwiek do pojazdu przechodzi przez niezależne blokady **fail-closed**:

1. **`SafetyGate` (Python):** Wymaga świeżej zmierzonej telemetrii — napięcia akumulatora (`>= 12.2 V` kodowanie/serwis, `>= 13.2 V` flash/security lifecycle), wyłączonego silnika (`RPM == 0`), postoju (`0 km/h`) oraz jawnego potwierdzenia postoju pojazdu.
2. **Blokada DME / DDE (`0x12` / `0x13`):** Sterowniki silnika są domyślnie zablokowane przed zapisem w kodowaniu, flashowaniu, FSC, EDIABAS i ABL. Można je świadomie odblokować w `config/bridge.toml` (`[safety] protect_dme = false`) lub dla konkretnego wywołania (`allow_dme_flash=True`).
3. **Zweryfikowany Golden Backup:** Wymaga aktualnej, nienaruszonej kopii zapasowej zgodnej co do 17-znakowego VIN-u (sumy SHA-256 plików + HMAC manifestu).
4. **Dwuetapowy `dry_run=True` -> `confirm_plan_hash`:** Narzędzia zapisu domyślnie wykonują `dry_run=True` i wystawiają jednorazowy `plan_hash` powiązany z VIN-em, parametrami i niezmiennymi migawkami plików (ochrona przed podmianą TOCTOU).
5. **`VehicleBusArbiter`:** Wieloprocesowy mutex Windows pilnuje, aby E-Sys, ISTA+, EDIABAS i Web UI nigdy nie kolidowały na magistrali, blokuje start przy otwartych zewnętrznych aplikacjach BMW (`E-Sys.exe`, `ISTAGUI.exe`, `Tool32`) i **nigdy nie zabija (`taskkill`) aktywnego zapisu ECU** — w razie timeoutu lub przerwania zatrzaskuje magistralę w stanie `UNKNOWN` do ręcznej weryfikacji przez operatora.
6. **Strażniki w workerach natywnych:** Worker C# weryfikuje tokeny **HMAC-SHA256**, białe listy jobów/akcji read-only oraz ścieżki UNC/reparse zanim dotknie dysku lub `api64.dll`; worker Java 11 wymusza symetryczną weryfikację 17-znakowego VIN-u, obronę XXE, atomowe zapisy i podpisywanie BTLD fail-closed.
7. **Kokpit Web UI Zero-Write:** Panel pod `http://127.0.0.1:8765` nie ma żadnych endpointów zapisu i automatycznie ustępuje magistrali, gdy AI uruchamia narzędzie na żywo.

> **Uczciwa uwaga:** Zabezpieczenia wyłapują błędy oprogramowania, wyścigi na magistrali i przypadkowe wywołania, **ale nie zastąpią człowieka ani prostownika**. Przed każdym zapisem sprawdź wygenerowany plan `dry_run` i podepnij stabilizowany zasilacz.

---

## Szybka instalacja

```powershell
git clone https://github.com/PolcioHubi/bmw-ai-bridge.git
cd bmw-ai-bridge
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

Skrypt `setup.ps1` wykrywa lokalne instalacje BMW, tworzy `.venv`, kompiluje oba workery natywne (`BmwIstaBridge.exe` oraz `workers/esys-java/build/*.class`) przeciwko Twoim bibliotekom, generuje `config/bridge.toml`, uruchamia `doctor` i wypisuje gotowy fragment JSON do wklejenia do Claude Desktop, Cursor, Antigravity lub Codex.

### Przydatne komendy

```powershell
# Sprawdzenie środowiska, ścieżek, workerów i lokalnych baz
.\.venv\Scripts\python.exe -X utf8 -m bmw_ai_bridge.cli doctor

# Uruchomienie serwera MCP (stdio)
.\.venv\Scripts\python.exe -X utf8 -m bmw_ai_bridge.cli serve

# Uruchomienie Kokpitu Web UI Zero-Write (http://127.0.0.1:8765)
.\.venv\Scripts\python.exe -X utf8 -m bmw_ai_bridge.cli ui

# Instalacja zależności dev i uruchomienie pełnego zestawu testów (287 testów)
.\.venv\Scripts\pip.exe install -e ".[dev]"
.\.venv\Scripts\pytest.exe -q
```

---

## Kokpit Web UI Zero-Write

Uruchom `bmw_ai_bridge.cli ui` i otwórz `http://127.0.0.1:8765` (przełącznik **PL / EN** w górnym pasku):

![BMW AI Bridge — Przegląd Kokpitu](docs/screenshots/cockpit-overview.png)

<details>
<summary><strong>Więcej zrzutów ekranu (Telemetria Live i Katalog Cheat Sheets XML)</strong></summary>

<br/>

**Telemetria Live i wykresy w czasie rzeczywistym (Symulacja biurkowa / EDIABAS Read-Only)**
![BMW AI Bridge — Telemetria Live](docs/screenshots/cockpit-telemetry.png)

**E-Sys Offline — 23 przeszukiwalne pliki Cheat Sheets XML i OpenCAFDMap**
![BMW AI Bridge — E-Sys Offline Cheat Sheets](docs/screenshots/cockpit-esys-cheatsheets.png)

</details>

- **Przegląd:** Strumień wywołań AI na żywo, topologia sterowników ECU i automatyczny podgląd kontekstu.
- **ISTA+ Baza:** Wyszukiwarka DTC offline, instrukcje napraw z powiększanymi zdjęciami i interaktywne schematy SVG.
- **Telemetria:** Wskaźniki na żywo, podwójne wykresy, stoper 0–100 km/h, symulacja biurkowa i eksport CSV.
- **E-Sys Offline:** Przeglądarka SVT, 23 pliki Cheat Sheets XML, OpenCAFDMap, Golden Backupy i słowniki FSC/SFA.
- **Bezpieczeństwo:** Stan `VehicleBusArbiter`, progi `SafetyGate` i dziennik audytu.

---

## Wymagania i zgodność wersji

### Wymagania systemowe i narzędzia budowania

| Komponent | Wymaganie |
|---|---|
| System | Windows 10 / 11 (64-bit) |
| Python | 3.11+ (64-bit) |
| JDK (do kompilacji workera Java) | JDK 11+ lub 21 (np. Eclipse Temurin; w runtime JDK 17+ wymagane dla E-Sys `26.10+`) |
| .NET SDK (do kompilacji workera C#) | .NET SDK 8/9 + **.NET Framework 4.8 Developer Pack** |
| BMW PSdZData | **4.62.12** bazowo (Lite do kodowania / Full do flashowania) |

*W repozytorium nie ma żadnych własnościowych plików BMW — program korzysta wyłącznie z Twoich lokalnych instalacji.*

### Macierz zgodności E-Sys

| Wersja E-Sys | Runtime / Architektura | Status | Uwagi |
|---|---|---|---|
| **E-Sys `26.10.01`** | Zulu JDK 17 (64-bit, `psdz-api` v61) | **Zweryfikowana** *(live worker + CLI sim)* | Pełna obsługa nowości 26.10 CLI i PSdZ (`FileSearch` / `find_swe_files`, CRL/CA, kwalifikacja NCD, KDS SP25, `-readVcmVpc`, `-pdxEdit`, `-ncd2Fwl`, TAL preprocessing-only/SMAC/BIP ref); auto-detekcja JDK 17 w `setup.ps1`/`doctor.py` |
| **E-Sys `25.10` (`25.10.03`)** | Zulu JDK 11 (64-bit, `psdz-api` v52) | **Zweryfikowana** *(żywe BMW F48 + worker + CLI)* | Wersja bazowa; pełna obsługa FA/SVT/VCM/CAFD/NCD/TAL/FSC/SecOC/IPsec/CERT; flagi tylko z 26.10 czysto blokowane pre-flightem |
| **E-Sys `24.04.00`** | Zulu JDK 11 (64-bit, `psdz-api` v52) | **Zweryfikowana** *(live worker + JAR/XSD sim)* | Pełny worker PSdZ + klasyczne komendy batch (`-readVcmVcp`, `-addTLSCertificate`, `-service29Csr`); `<sfaDeploy>` i właściwości 25.10+ pomijane automatycznie |
| **E-Sys `23.10.00`** | Zulu JDK 11 (64-bit, `psdz-api` v52) | **Zweryfikowana** *(live worker + CLI sim)* | Pełny worker PSdZ + batch; `<sfaDeploy>` XSD oraz flagi 25.10+/26.10+ czysto odcinane pre-flightem |
| **E-Sys `22.06`** *(oraz `22.x`)* | Zulu JDK 11 (64-bit, `psdz-api` v52; potwierdzone też przez społeczność na JDK 21) | **Zweryfikowana** *(live worker + CLI sim + społeczność)* | Pełna obsługa rdzeniowa workera PSdZ i batch (`info`, `list_targets`, `inspect_caf`, `kis_lookup`, kodowanie/SVT/TAL/VCM/SFA/FSC); API wyłącznie z E-Sys 23+/25+/26+ (`SecureDiagnostics` / SecOC / `FileSearch`) czysto izolowane refleksją i pre-flightem |
| **E-Sys `3.x` (`3.27–3.40`)** | 32-bit Java 8 / stare PSdZ 4.x | **Brak wsparcia w workerze PSdZ** | Starsza generacja (brak `SecureCoding` / NCD 2.0 / SFA / batch servera). `setup.ps1` czysto pomija workera Java, a ISTA+, EDIABAS, telemetria, Web UI i offline OpenCAFDMap działają normalnie |

### Macierz zgodności ISTA+ i EDIABAS

| Wersja ISTA+ / EDIABAS | Runtime / Architektura | Status | Uwagi |
|---|---|---|---|
| **ISTA+ `4.62.11`** + **EDIABAS `7.7.3`** | 64-bit x64 (`api64.dll` + `EdiabasLib`) | **Zweryfikowana** *(żywe BMW F48 + 88 GB KB + worker)* | Wersja bazowa; pełne `SQLiteDBs` + `ConWoyDb`, 23 437 ABL, 1 433 `.prg`, `TestAutomation` (23 akcje), ENET/ICOM/D-CAN |
| **ISTA+ `4.39.20.24455` Standalone** + **EDIABAS `7.3.0`** | 32-bit x86 (`api32.dll` + natywne `OBD32.dll`) | **Zweryfikowana** *(live x86 worker sim)* | `setup.ps1` sam wykrywa bitowość PE `ISTAGUI.exe` i kompiluje workera x86 (`bin\Release\x86\BmwIstaBridge.exe`); obsługuje `RheingoldDatabaseSQLiteConnector.dll`, `SQLite.Interop.dll` x86, natywne `OBD32.dll` D-CAN, relatywne `Logs`/`Print` i dynamiczne akcje `TestAutomation` (`GenerateVehicleReportAction`) |
| **ISTA+ `4.57.21`** + **EDIABAS `api64`** | 64-bit x64 | **Potwierdzona przez społeczność** *(warsztat `doctor` OK)* | Potwierdzona w działającym warsztacie BMW (`TestAutomation` OK, 22 635 ABL, 2 038 `.prg` / 511 `.grp`, F020) |
| **ISTA+ `4.57.30` – `4.61.40`** *(Standalone i ISPI)* | 64-bit x64 | **Planowana / testy społeczności** | Ta sama linia x64 `.NET 4.8` / `SQLiteDBs` (`ConWoyDb.sqlite` opcjonalne); docelowe wersje: `4.61.40`, `4.61.30`, `4.61.20`, `4.61.12`, `4.60.40`, `4.60.30`, `4.60.20`, `4.60.13`, `4.59.12`, `4.58.41`, `4.58.32`, `4.57.30` |

Jeśli na Twojej wersji E-Sys lub ISTA+ pojawi się błąd budowania albo uruchomienia, otwórz **[zgłoszenie Version Support](https://github.com/PolcioHubi/bmw-ai-bridge/issues/new?template=version_support.md)** z tekstowym logiem błędu i plikiem `compat_report.txt` z szablonu (**nigdy nie wrzucaj własnościowych plików BMW `.jar`, `.dll`, `.exe` ani `.sqlite`**).

---

## Roadmapa

- [x] Pełny modułowy refaktor SRP w Pythonie, Java 11, C# .NET 4.8, Kokpicie UI i testach (`v0.3.0`, 0 plików > 1 800 linii).
- [x] Wielofalowe audyty bezpieczeństwa, IPC, parserów, ISTA+ KB oraz workerów natywnych (`565/565` testów na zielono).
- [ ] Weryfikacja zapisu kodowania na żywo (`dry_run=False`) na BMW F48 z podłączonym prostownikiem/zasilaczem.
- [ ] Testy terenowe na kolejnych seriach BMW (E/F/G/U/I) oraz sprzęcie D-CAN dzięki zgłoszeniom społeczności.
- [ ] Potwierdzenie zgodności z pozostałą planowaną macierzą ISTA+ (`4.57`–`4.61`) (wszystkie 5 E-Sys `22.06`/`23.10`/`24.04`/`25.10`/`26.10` oraz ISTA+ `4.39.20` + `4.62.11` zweryfikowane; `4.57.21` potwierdzona przez społeczność).
- [ ] Rozbudowa presetów modelowych obok uniwersalnych presetów `.grp` i F48.

---

## Źródła danych społecznościowych

Repozytorium zawiera wyłącznie otwarte metadane społecznościowe:
- **OpenCAFDMap** (`data/opencafdmap/`) — tabele mapowania CAFD oraz metadane FA/SA z [OpenCAFDMap](https://github.com/shamair28/OpenCAFDMap) (licencja w `data/opencafdmap/LICENSE`).
- **BMW E-Sys XML Cheat Sheets** (`data/cheatsheets/`) — społecznościowe pliki XML FDL (Almaretto i społeczność E-Sys Launcher / BimmerUtility / Bimmerpost; oryginalne nagłówki autorów zachowane).

---

## Licencja

Udostępniane na licencji **[PolyForm Noncommercial License 1.0.0](LICENSE)** (`PolyForm-Noncommercial-1.0.0`):
- Darmowe do użytku **prywatnego, edukacyjnego i niekomercyjnego**.
- Użytek komercyjny wymaga pisemnej zgody autora.
- **Niezależne warsztaty BMW:** Otwórz [GitHub Issue](https://github.com/PolcioHubi/bmw-ai-bridge/issues/new) z nazwą warsztatu — chętnie udzielam **bezpłatnej pisemnej zgody** na wewnętrzne użycie w diagnostyce i kodowaniu aut klientów (odsprzedaż/sublicencjonowanie samego programu lub oferowanie go jako płatnego SaaS pozostaje zakazane).
- Dane społecznościowe w `data/opencafdmap/` pozostają objęte własną licencją źródłową.

---

## Zastrzeżenie

Oprogramowanie udostępniane jest w stanie **„TAK JAK JEST” (AS IS)**, bez żadnej gwarancji. Diagnostyka, kodowanie i flashowanie sterowników ECU zawsze wiążą się z ryzykiem. Zawsze podłączaj stabilizowany zasilacz warsztatowy przed zapisem do pojazdu, weryfikuj każdy plan `dry_run` przed zatwierdzeniem i korzystaj z narzędzia na własną odpowiedzialność.

<!-- Słowa kluczowe: BMW MCP, ISTA MCP, ISTA+ MCP, E-Sys MCP, ESys MCP, EDIABAS MCP, Tool32 MCP, PSdZData MCP, kodowanie BMW AI, programowanie BMW MCP, diagnostyka BMW Model Context Protocol, kodowanie FDL, kodowanie VO, OpenCAFDMap -->

<div align="center">

<p align="right"><a href="README.md">English</a> | <strong>Polski</strong></p>

# BMW AI Bridge (`bmw-ai-bridge`)

### Natywny serwer AI MCP dla BMW E-Sys, PSdZData, ISTA+ i EDIABAS (Tool32)

Podłącz **Claude Desktop, Cursor, Codex, Antigravity** lub dowolnego klienta **Model Context Protocol (MCP)** bezpośrednio do Twoich lokalnych programów BMW na Windows x64 — z **wielowarstwowymi zabezpieczeniami fail-closed** oraz **Kokpitem Web UI Zero-Write (PL / EN)**.

[![Platform](https://img.shields.io/badge/System-Windows%20x64-0078D6?style=flat-square&logo=windows)](#wymagania)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](#wymagania)
[![Java](https://img.shields.io/badge/Worker%20PSdZ-Java%2011-ED8B00?style=flat-square&logo=openjdk&logoColor=white)](#architektura)
[![.NET](https://img.shields.io/badge/Worker%20ISTA-.NET%204.8%20x64-512BD4?style=flat-square&logo=dotnet&logoColor=white)](#architektura)
[![MCP Tools](https://img.shields.io/badge/MCP-40%20Narzędzi%20%7C%2010%20Zasobów%20%7C%206%20Promptów-10B981?style=flat-square)](#macierz-funkcji)
[![Tests](https://img.shields.io/badge/Testy%20automatyczne-171%2F171%20OK-22C55E?style=flat-square)](#szybka-instalacja-1-komenda)
[![Live HIL](https://img.shields.io/badge/Testowane%20na%20żywym%20aucie-BMW%20F48%20(ENET)-0EA5E9?style=flat-square)](#macierz-funkcji)
[![UI Cockpit](https://img.shields.io/badge/Web%20UI-Zero--Write%20(PL%20%2F%20EN)-6366F1?style=flat-square)](#kokpit-web-ui-zero-write)
[![License](https://img.shields.io/badge/Licencja-PolyForm%20Noncommercial%201.0.0-F59E0B?style=flat-square)](LICENSE)

[Macierz funkcji](#-macierz-funkcji) • [Architektura](#-architektura) • [Zabezpieczenia](#-jak-działają-zabezpieczenia) • [Szybka instalacja](#-szybka-instalacja-1-komenda) • [Obsługiwane auta i presety](#-obsługiwane-pojazdy-i-presety) • [Roadmapa](#-roadmapa-i-znane-ograniczenia)

</div>

---

> [!IMPORTANT]
> **Niezależne warsztaty BMW i użytek komercyjny:**
> Projekt jest na licencji **PolyForm Noncommercial 1.0.0** (darmowy do użytku prywatnego i edukacyjnego). **Prowadzisz niezależny warsztat BMW?** Wystarczy [otworzyć GitHub Issue](https://github.com/PolcioHubi/bmw-ai-bridge/issues/new) z nazwą warsztatu — chętnie udzielam **bezpłatnej pisemnej zgody** na wewnętrzne użycie w diagnostyce i kodowaniu aut klientów (zakazana pozostaje odsprzedaż/sublicencjonowanie samego programu lub oferowanie go jako płatnego SaaS).

> [!TIP]
> **Przetestowane na żywym samochodzie (BMW F48 X1 xDrive28i — ENET / BN2020):**
> Projekt został już sprawdzony na żywym BMW F48 w pełnym zakresie **diagnostyki, live telemetrii, E-Sys/PSdZ VCM/SVT/NCD, Golden Backupu, planów ISTA KB, patchowania/podpisywania FDL i blokad SafetyGate** (**77/77** testów automatycznych na zielono):
> - **Zweryfikowane na żywym aucie:** `bridge_doctor`, `vehicle_discover_enet`, `vehicle_connect`, `ista_vin_decode`, `vehicle_health_report` (`19/19` ECU `complete`), `ediabas_live_telemetry` (wszystkie 5 presetów — `54/54` odczytów OK), `vehicle_pre_purchase_audit`, `esys_read_vcm` (Java 11 PSdZ — VIN, I-Step, FA, SVT `20/20` ECU), `vehicle_snapshot_backup` (`full_backup=True`, zweryfikowane SHA-256 **22× `.ncd`** + FA/SVT/FP/FSC/I-Step/DTC), `esys_cafd_inspect_search` (`inspect` + `ncd_to_fdl`), `esys_fdl_patch_ncd` (CPS + podpisywanie BTLD), `esys_coding_plan_diff`, `esys_svt_tal_calculate`, `esys_coding_execute` (`dry_run=True` + blokada SafetyGate `< 12.2 V`), `ista_calculate_test_plan` oraz Kokpit Web UI Zero-Write.
> - **Kolejny krok:** Pierwszy zapis kodowania na żywo (`esys_coding_execute(dry_run=False)`) z podłączonym prostownikiem/zasilaczem. Jeśli na innych seriach/ECU coś zachowa się dziwnie — śmiało [załóż Issue na GitHubie](https://github.com/PolcioHubi/bmw-ai-bridge/issues) i wrzuć logi!

> [!NOTE]
> **Struktura kodu (planowane porządki):**
> Dwa główne pliki (`src/bmw_ai_bridge/server.py` oraz `workers/esys-java/EsysPsdzWorker.java`) są chwilowo duże i monolityczne. To stan przejściowy — zaraz po testach na żywym aucie zostaną ładnie rozbite na uporządkowane foldery i moduły.

---

## Macierz funkcji

### E-Sys 25.10 i PSdZData 4.62.12 (Kodowanie BMW, VO/FA, TAL i Programowanie MCP)

| Status | Funkcja | Szczegóły / Narzędzia MCP |
| :---: |---|---|
| ✅ | **Odczyt VCM (FA, SVT_ist, I-Step, VIN)** | Odczyt na żywo po ENET / ICOM + auto-wykrywanie (`esys_read_vcm`, `vehicle_discover_enet`) |
| ✅ | **Edycja FA / VO (Doposażenia)** | Dodawanie/usuwanie kodów SALAPA, HO-Wort, Zeitkriterium, dekodowanie FP offline (`esys_fa_edit`) |
| ✅ | **Obliczanie SVT_soll i TAL** | Pełna topologia docelowa, obliczanie TAL i inspekcja XML (`esys_svt_tal_calculate`) |
| ✅ | **Wyszukiwanie i odczyt CAFD (Un-Trimming)** | 587 społecznościowych tabel **OpenCAFDMap** + **23 pliki Cheat Sheets XML** (`esys_cafd_inspect_search`) |
| ✅ | **Patchowanie FDL (Coding 1 / 2 / 3)** | Patchowanie `.ncd` (maski bitowe i nazwy symboliczne), aktualizacja **CPS**, **RT-3 fail-closed podpisywanie BTLD**, `SubCVN` (`esys_fdl_patch_ncd`) |
| ✅ | **Plan kodowania, Diff i Kodowanie Live** | Porównanie NCD/FA/SVT przed zapisem + dry-run `plan_hash` + zapis (`esys_coding_plan_diff`, `esys_diff_compare`, `esys_coding_execute`) |
| ✅ | **Wykonywanie TAL (Flash / Aktualizacje)** | Filtrowany TAL z blokadą DME `0x12`/`0x13` i progiem `>= 13.2 V` (`esys_tal_execute`) |
| ✅ | **Golden Backup i weryfikacja SHA-256** | Pełny backup FA + SVT + żywych NCD z manifestem SHA-256 (`vehicle_snapshot_backup`, `vehicle_backups_manage`) |
| ✅ | **Eksplorator KIS / ODX Offline** | Horyzonty I-Step, zależności SWE, podgląd ODX (`esys_kis_explorer`) |
| ✅ | **FSC / SWT i Secure Diagnostics** | Status SWT, Service 29, kontrola KDS, żądania Programming Tokens, słownik SFA (`esys_fsc_swt`, `esys_secure_diagnostics`, `esys_ecu_advanced`) |
| ✅ | **Testy na żywym aucie (Odczyt / Backup / Dry-Run)** | Zweryfikowane na żywym BMW F48 (ENET): SVT 20/20 ECU, Golden Backup 22× NCD, telemetria 54/54, SafetyGate; zapis live w kolejnym kroku |
| ☐ | **Secure Coding 2.0 (NCD 2.0) Online Backend** | Wymaga oficjalnego serwera podpisującego BMW (niedostępne offline) |

---

### ISTA+ 4.62.11 i EDIABAS 7.7.3 (Diagnostyka BMW, Instrukcje, Schematy i Tool32 MCP)

| Status | Funkcja | Szczegóły / Narzędzia MCP |
| :---: |---|---|
| ✅ | **Lokalna baza wiedzy ISTA+ SQLite (Offline)** | Błyskawiczne 2-fazowe wyszukiwanie BM25 FTS5 po `xmlvalueprimitive` i `streamdataprimitive` (`ista_search_documents`, `ista_get_document`) |
| ✅ | **Wyszukiwarka błędów DTC i Dekoder VIN** | Kody hex/dec + dekoder VIN ISO 3779 całej grupy BMW (`ista_fault_lookup`, `ista_vin_decode`) |
| ✅ | **Interaktywne schematy elektryczne SVG (SSP)** | Wyszukiwanie, podświetlanie komponentów i pinów, pan/zoom (`ista_wiring_diagram`, `ista_component_lookup`) |
| ✅ | **Momenty dokręcania i specyfikacje płynów** | Strukturalne Nm / kąty / flagi wymiany śrub oraz normy olejów Longlife (`ista_torques_and_specs`) |
| ✅ | **Test pojazdu, Plan testów i Plan środków** | Automatyzacja `TestAutomation.exe` + parser raportów XML/JSON/HTML (`ista_vehicle_test`, `ista_calculate_test_plan`, `ista_measures_plan`, `ista_test_automation_workflow`) |
| ✅ | **Funkcje serwisowe ABL (23 437 modułów)** | Wyszukiwanie, inspekcja i uruchamianie procedur serwisowych ABL (`ista_service_functions_list`, `ista_abl_session`) |
| ✅ | **Natywny EDIABAS 64-bit (`api64.dll`)** | Bezpośrednie wywoływanie jobów po ENET, ICOM oraz przez dedykowany worker **D-CAN (`EdiabasLib`)** (`ediabas_run_job`, `ediabas_clear_faults`) |
| ✅ | **Offline Inspektor Tool32 BEST/2** | Podgląd 1 433 plików `.prg` i 433 `.grp` (joby, argumenty, wyniki, tabele) bez podpinania auta (`ediabas_sgbd_catalog`, `ediabas_sgbd_inspect_deep`) |
| ✅ | **Telemetria Live, Raport Zdrowia i Audyt Przedzakupowy** | Telemetria multi-ECU, pełny raport zdrowia oraz audyt przedzakupowy (liczniki flash, przebieg, ACSM EDR, akumulator) (`ediabas_live_telemetry`, `vehicle_health_report`, `vehicle_pre_purchase_audit`) |
| ✅ | **Kokpit Web UI Zero-Write (PL / EN)** | Lokalny panel `127.0.0.1:8765`, topologia ECU, przeglądarka SVG i wskaźniki (`bmw_ai_bridge.cli ui`) |
| ✅ | **Testy na żywym aucie (ENET — Odczyt / Telemetria / Backup)** | Zweryfikowane na żywo na BMW F48 (19/19 ECU, 88/88 odczyty telemetrii w czasie jazdy, backup 22× NCD); testy automatyczne 171/171 OK |
| ☐ | **Refaktor struktury na foldery** | Rozbicie dużych plików `server.py` i `EsysPsdzWorker.java` zaraz po testach na aucie |

---

## Architektura

```mermaid
flowchart LR
    AI["Klient AI<br/>Claude / Cursor / Codex / Antigravity"] <-->|MCP stdio| MCP["Serwer MCP bmw-ai-bridge<br/>Python 3.11+ (40 narzędzi)"]
    UI["Kokpit Web UI Zero-Write<br/>127.0.0.1:8765 (PL / EN)"] -.->|SSE Tylko Odczyt| MCP

    subgraph Safety["Warstwa bezpieczeństwa (Fail-Closed)"]
        SG["SafetyGate<br/>Napięcie / RPM=0 / Blokada DME<br/>Golden Backup / plan_hash"]
        ARB["VehicleBusArbiter<br/>Mutex OS / Wykrywanie aplikacji BMW<br/>Zatrzask UNKNOWN"]
    end

    MCP --> Safety
    Safety --> JAVA["Worker Java 11 PSdZ<br/>E-Sys 25.10 + PSdZData 4.62"]
    Safety --> DOTNET["Worker C# .NET 4.8 x64<br/>ISTA+ 4.62 + EDIABAS 7.7.3<br/>WorkerSafetyGuard (HMAC-SHA256)"]
    MCP --> KB["Baza Offline SQLite<br/>ISTA+ FTS5 + OpenCAFDMap<br/>+ 23 pliki Cheat Sheets XML"]

    JAVA <-->|ENET / ICOM| CAR["Pojazd BMW / MINI / RR"]
    DOTNET <-->|ENET / ICOM / D-CAN| CAR
```

---

## Jak działają zabezpieczenia

Każda operacja zapisująca cokolwiek do auta przechodzi przez niezależne warstwy **fail-closed** (w razie wątpliwości — blokada), dzięki czemu nic nie powinno się zepsuć:

| Warstwa | Mechanizm ochrony |
|---|---|
| **1. `SafetyGate` (Python)** | Wymaga zmierzonego napięcia (`>= 12.2 V` kodowanie/serwis, `>= 13.2 V` flash/security lifecycle), **wyłączonego silnika (`RPM == 0`)** i **postoju (`0 km/h`)** ze świeżej telemetrii. |
| **2. Ochrona DME / DDE (`0x12`/`0x13`)** | Sterowniki silnika są **domyślnie zablokowane dla bezpieczeństwa** przed zapisem w kodowaniu, flashowaniu, FSC, EDIABAS i ABL — da się to w każdej chwili odblokować w `config/bridge.toml` (`[safety] protect_dme = false`) lub jednorazowo parametrem `allow_dme_flash=True`. |
| **3. Golden Backup SHA-256** | Wymaga aktualnej, zweryfikowanej kopii zapasowej zgodnej co do 17-znakowego VIN-u przed każdą operacją zapisu. |
| **4. Dwuetapowy `confirm_plan_hash`** | Każde narzędzie zapisu startuje domyślnie w `dry_run=True` i wydaje jednorazowy kryptograficzny `plan_hash` powiązany z VIN-em i sumami SHA-256 plików. |
| **5. `VehicleBusArbiter`** | Wieloprocesowy mutex pilnuje, żeby E-Sys, ISTA+, EDIABAS i UI nigdy nie nadawały jednocześnie; wykrywa zewnętrzne aplikacje (`E-Sys.exe`, `ISTAGUI.exe`, `Tool32`); **NIGDY nie zabija (`taskkill`) aktywnego zapisu ECU** — zamiast tego zatrzaskuje magistralę w `UNKNOWN`. |
| **6. Strażniki w workerach natywnych** | C# `WorkerSafetyGuard` weryfikuje tokeny **HMAC-SHA256** i białe listy read-only; Java 11 wymusza symetryczną weryfikację 17-znakowego VIN-u na żywo, obronę XXE, atomowy zapis i **RT-3 fail-closed podpisywanie BTLD**. |
| **7. Kokpit Web UI Zero-Write** | Lokalny interfejs `127.0.0.1` nie posiada żadnych endpointów zapisu i automatycznie ustępuje magistrali, gdy AI zaczyna pracę. |

---

## Obsługiwane pojazdy i presety

- **Uniwersalna obsługa wszystkich serii:** Rejestr obejmuje **258 kodów nadwozi BMW, MINI, Rolls-Royce i BMW Motorrad** rozłożonych na wszystkie **23 `mainseries` PSdZ (E / F / G / U / I / NA / MINI / RR / Motorrad)**.
- **Uniwersalne presety (dla każdego BMW):** Zawiera **32 uniwersalne procedury serwisowe EDIABAS** (rejestracja akumulatora, IBS, CBS, DPF/SCR dla diesli, ACSM EDR itd.) oraz **9 uniwersalnych presetów telemetrii** korzystających z oficjalnych plików grupowych `.grp` (`g_motor`, `d_motor`, `g_kombi`, `g_cas`, `g_dsc`, `g_egs`) — EDIABAS sam dobiera właściwy `.prg` dla Twojego sterownika.
- **Przykładowe presety pod konkretny model:** Dodatkowo w `presets.py` jest rozbudowana paczka dla **BMW X1 F48 / UKL2** (43 procedury serwisowe, 5 presetów telemetrii, 12 presetów kodowania FDL) jako gotowy wzorzec.

---

## Wymagania

| Komponent | Zalecana / testowana wersja |
|---|---|
| System | Windows 10 / 11 (64-bit) |
| Python | 3.11+ (64-bit) |
| JDK (do kompilacji workera Java) | JDK 11+ lub 21 (np. Eclipse Temurin) |
| .NET SDK (do kompilacji workera C#) | .NET SDK 8/9 + **.NET Framework 4.8 Developer Pack** |
| BMW E-Sys | **25.10** (wymagana lokalna instalacja) |
| BMW PSdZData | **4.62.12** (Lite do kodowania / Full do flashowania) |
| BMW ISTA+ | **4.62.11** (z `SQLiteDBs` i `Testmodule`) |
| EDIABAS | **7.7.3** (wbudowany w ISTA+ lub osobny) |

> **W repozytorium nie ma żadnych własnościowych plików BMW.** Musisz mieć własne lokalne instalacje E-Sys, PSdZData, ISTA+ i EDIABAS.

### Inne wersje ISTA+ / E-Sys (Chcesz wsparcie dla swojej wersji?)

Ponieważ `setup.ps1` kompiluje oba workery lokalnie przeciwko plikom zainstalowanym u Ciebie:
- **Zweryfikowane lokalnie:** **E-Sys 25.10** + **PSdZData 4.62.12** + **ISTA+ 4.62.11** (64-bit).
- **Duża szansa, że zadziała od razu:** 64-bitowa **ISTA+ 4.35–4.6x+** (z `Ediabas\BIN\api64.dll`) oraz 64-bitowy **E-Sys 23.x–26.x+** (Java 11+).
- **Planowana lista wersji do potwierdzenia pełnej zgodności:**
  - **E-Sys:** `26.10.01`, `24.04.00`, `23.10` *(oprócz zweryfikowanego `25.10`)*
  - **ISTA+ Standalone:** `4.61.40`, `4.61.30`, `4.61.20`, `4.61.12`, `4.60.40`, `4.60.30`, `4.60.20`, `4.60.13`, `4.59.12`, `4.58.41`, `4.58.32`, `4.57.30`, `4.39.20` *(oprócz zweryfikowanej `4.62.11`)*
- **Starsze wersje** (np. 32-bitowa ISTA < 4.32 albo starszy E-Sys 3.27–3.40 / 22.x bez nowszych klas PSdZ API jak `SecureDiagnostics` / `SecureCoding` / `SFA`) mogą nie przejść kompilacji `javac` lub różnić się w `TestAutomation.exe`.

Masz inną wersję i trafiłeś na błąd? **[Otwórz zgłoszenie Version Support](https://github.com/PolcioHubi/bmw-ai-bridge/issues/new?template=version_support.md)** i wklej log błędu z `.\setup.ps1` / `doctor` oraz tekstowy raport metadanych z szablonu (`compat_report.txt` — same nazwy klas i sygnatury metod). **Nie wrzucaj żadnych własnościowych plików BMW (`.jar`, `.dll`, `.exe`, `.sqlite`)** — czyste logi i sygnatury z `javap` w zupełności wystarczą, żeby dopisać wsparcie dla Twojej wersji.

---

## Szybka instalacja (1 komenda)

```powershell
git clone https://github.com/PolcioHubi/bmw-ai-bridge.git
cd bmw-ai-bridge
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

Skrypt `setup.ps1` automatycznie wykrywa ścieżki BMW, tworzy `.venv`, kompiluje oba workery natywne (`BmwIstaBridge.exe` + `EsysPsdzWorker.class`), generuje `config/bridge.toml`, uruchamia `bridge doctor` i wyświetla gotowy fragment JSON do wklejenia do **Claude Desktop, Cursor, Antigravity lub Codex**.

### Przydatne komendy

```powershell
# Diagnostyka środowiska
.\.venv\Scripts\python.exe -X utf8 -m bmw_ai_bridge.cli doctor

# Uruchomienie serwera MCP (stdio)
.\.venv\Scripts\python.exe -X utf8 -m bmw_ai_bridge.cli serve

# Uruchomienie Kokpitu Web UI Zero-Write (http://127.0.0.1:8765)
.\.venv\Scripts\python.exe -X utf8 -m bmw_ai_bridge.cli ui

# Instalacja opcjonalnych zależności dev/test i pełna suita testów automatycznych (77 testów)
.\.venv\Scripts\pip.exe install -e ".[dev]"
.\.venv\Scripts\pytest.exe -q
```

---

## Kokpit Web UI Zero-Write

Uruchom `bmw_ai_bridge.cli ui` i otwórz `http://127.0.0.1:8765`, aby korzystać z lokalnego, w 100% offline panelu **Zero-Write** z przełącznikiem języka **PL / EN** w górnym menu:

![BMW AI Bridge — Przegląd Kokpitu](docs/screenshots/cockpit-overview.png)

<details>
<summary><strong>Więcej zrzutów ekranu (Telemetria Live i Katalog Cheat Sheets XML)</strong></summary>

<br/>

**Telemetria Live i wykresy w czasie rzeczywistym (Symulacja biurkowa / EDIABAS Read-Only)**
![BMW AI Bridge — Telemetria Live](docs/screenshots/cockpit-telemetry.png)

**E-Sys Offline — 23 przeszukiwalne pliki Cheat Sheets XML i OpenCAFDMap**
![BMW AI Bridge — E-Sys Offline Cheat Sheets](docs/screenshots/cockpit-esys-cheatsheets.png)

</details>

- **Przegląd:** Strumień wywołań AI na żywo, topologia sterowników ECU i automatyczny podgląd kontekstu AI.
- **ISTA+ Baza:** Wyszukiwarka DTC, instrukcje napraw ze zdjęciami i interaktywne schematy elektryczne SVG.
- **Telemetria:** Wskaźniki na żywo, dwa wykresy w czasie rzeczywistym, stoper 0–100 km/h, symulacja biurkowa i eksport CSV.
- **E-Sys Offline:** Drzewo SVT, 23 pliki Cheat Sheets XML, przeglądarka OpenCAFDMap, Golden Backupy i słowniki FSC/SFA.
- **Bezpieczeństwo:** Stan blokady `VehicleBusArbiter`, progi `SafetyGate` i dziennik audytu.

---

## Roadmapa i znane ograniczenia

- [ ] Pełne testy na żywym pojeździe przez ENET i D-CAN (diagnostyka, Golden Backup, kodowanie FDL, funkcje serwisowe).
- [ ] Potwierdzenie pełnej współpracy z kolejnymi wersjami **E-Sys** (`26.10.01`, `24.04.00`, `23.10`) oraz **ISTA+ Standalone** (`4.61.40`, `4.61.30`, `4.61.20`, `4.61.12`, `4.60.40`, `4.60.30`, `4.60.20`, `4.60.13`, `4.59.12`, `4.58.41`, `4.58.32`, `4.57.30`, `4.39.20`).
- [ ] Refaktor dużych plików `server.py` i `EsysPsdzWorker.java` na przejrzyste podfoldery i moduły zaraz po testach na aucie.
- [ ] Rozbudowa paczek presetów pod kolejne modele obok uniwersalnych `.grp` i F48.

---

## Źródła danych społecznościowych (Credits)

Repozytorium zawiera wyłącznie otwarte, społecznościowe definicje kodowania (bez żadnych binariów BMW):
- **OpenCAFDMap** (`data/opencafdmap/`) — tabele mapowania CAFD oraz metadane FA/SA z projektu open-source [OpenCAFDMap](https://github.com/d00m2k/OpenCAFDMap) (licencja w `data/opencafdmap/LICENSE`).
- **BMW E-Sys XML Cheat Sheets** (`data/cheatsheets/`) — społecznościowe pliki XML FDL (Almaretto oraz społeczność E-Sys Launcher / BimmerUtility / Bimmerpost — autorzy każdego pliku są zachowani w nagłówkach XML).

---

## Licencja

Projekt jest udostępniany na licencji **[PolyForm Noncommercial License 1.0.0](LICENSE)** (`PolyForm-Noncommercial-1.0.0`).
- Możesz swobodnie używać, pobierać, forkować i modyfikować kod **do celów prywatnych, edukacyjnych i niekomercyjnych**.
- **Użytek komercyjny / zarobkowy jest zabroniony** bez pisemnej zgody autora (np. płatne usługi kodowania w warsztacie, sprzedaż narzędzia lub płatny SaaS).
- **Niezależne warsztaty BMW:** Otwórz [GitHub Issue](https://github.com/PolcioHubi/bmw-ai-bridge/issues/new) z nazwą warsztatu — chętnie udzielam **bezpłatnej pisemnej zgody** na wewnętrzne użycie w diagnostyce/kodowaniu aut klientów (z zachowaniem zakazu sprzedaży/sublicencjonowania samego `bmw-ai-bridge` lub jego forków jako płatnego produktu software/SaaS).
- Dołączone społecznościowe dane w `data/opencafdmap/` zachowują swoją oryginalną licencję z pliku `data/opencafdmap/LICENSE`.

---

## Zastrzeżenie (Disclaimer)

Oprogramowanie udostępniane jest w stanie **„TAK JAK JEST” (AS IS)**, bez żadnej gwarancji. Diagnostyka, kodowanie FDL/VO i flashowanie sterowników ECU zawsze wiążą się z ryzykiem. Podczas kodowania i flashowania zawsze używaj stabilizowanego prostownika/zasilacza warsztatowego, sprawdzaj plan z `dry_run=True` przed potwierdzeniem i korzystaj z narzędzia na własną odpowiedzialność.

<!-- Słowa kluczowe: BMW MCP, ISTA MCP, ISTA+ MCP, E-Sys MCP, ESys MCP, EDIABAS MCP, Tool32 MCP, PSdZData MCP, kodowanie BMW AI, programowanie BMW MCP, diagnostyka BMW Model Context Protocol, kodowanie FDL, kodowanie VO, OpenCAFDMap -->

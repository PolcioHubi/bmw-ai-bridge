<p align="right"><a href="README.md">English</a> | <strong>Polski</strong></p>

# `bmw-ai-bridge` — Natywny most AI MCP dla BMW E-Sys, PSdZData, ISTA+ i EDIABAS

Natywny **serwer MCP dla Windows x64** (**40 narzędzi**, **10 zasobów**, **6 promptów** oraz **Kokpit Web UI Zero-Write** w wersji **PL / EN**), który łączy asystentów AI bezpośrednio z Twoimi lokalnymi programami BMW:

- **E-Sys 25.10 + PSdZData 4.62.12** (natywny worker Java 11 PSdZ + `E-Sys.bat`)
- **ISTA+ 4.62.11** (natywny worker C# `.NET 4.8.1 x64` + lokalna baza wiedzy SQLite + `TestAutomation.exe` / ABL)
- **EDIABAS 7.7.3** (natywne 64-bitowe `api64.dll` + dedykowany worker D-CAN `EdiabasLib` + offline inspektor Tool32 BEST/2)

> [!WARNING]
> **Status projektu — przed pełnymi testami na żywym aucie:**
> Projekt przeszedł rozbudowane audyty bezpieczeństwa, analizę statyczną oraz pełną suitę testów automatycznych (**73/73 testy**), **ale nie był jeszcze dokładnie przetestowany na żywym samochodzie**. Testy na aucie zostaną przeprowadzone w najbliższych kilku dniach.
>
> Kodowanie, diagnostyka i odczyt powinny działać stabilnie, **natomiast jeśli cokolwiek się wywali, nie połączy albo zachowa dziwnie — śmiało zakładaj Issue na GitHubie i wrzucaj logi!**

> [!NOTE]
> **Struktura kodu (planowane porządki):**
> Dwa główne pliki (`src/bmw_ai_bridge/server.py` oraz `workers/esys-java/EsysPsdzWorker.java`) są chwilowo dość spore i monolityczne. To stan przejściowy — zaraz po testach na żywym aucie zostaną ładnie rozbite na uporządkowane foldery i moduły.

---

## Jakie funkcje obsługuje projekt

Obsługujemy praktycznie cały zakres diagnostyki, inżynierii i kodowania BMW:

- **E-Sys i PSdZData (13 narzędzi):**
  - Odczyt VCM (`FA`, `SVT_ist`, `I-Step`, `VIN`), edycja `FA` / VO (kody SALAPA / HO-Wort / Zeitkriterium), obliczanie `SVT_soll` i `TAL`.
  - Podgląd i wyszukiwanie parametrów `CAFD` (również przyciętych) dzięki społecznościowym mapom **OpenCAFDMap** + **23 plikom Cheat Sheets XML**, generowanie planów i diffów (`NCD`/`FA`/`SVT`), patchowanie FDL `.ncd` (Coding 1/2/3) z aktualizacją **CPS** i podpisywaniem **BTLD**, oraz wykonywanie kodowania i flashowania TAL.
  - Eksplorator KIS / ODX offline, obsługa FSC/SWT, Secure Diagnostics (Service 29, KDS, Programming Tokens, SFA).
- **Baza wiedzy i diagnostyka ISTA+ (13 narzędzi):**
  - Szybkie wyszukiwanie offline po lokalnych bazach SQLite ISTA+: dekodowanie błędów DTC, instrukcje napraw krok po kroku ze zdjęciami, interaktywne **schematy elektryczne SVG (SSP)** z powiększaniem i podświetlaniem komponentów, pinouty wtyczek (`PIB`/`CON`/`EBO`), **momenty dokręcania i specyfikacje płynów**.
  - Test pojazdu, obliczanie planu testów, lista funkcji serwisowych (23 437 modułów ABL), uruchamianie sesji ABL, workflow `TestAutomation.exe` oraz plany środków (Measures Plan).
- **EDIABAS 7.7.3 i Tool32 BEST/2 (5 narzędzi):**
  - Natywne wywoływanie jobów przez 64-bitowe `api64.dll` (ENET, ICOM, D-CAN), telemetria na żywo, kasowanie błędów oraz offline inspektor plików `.prg`/`.grp` (joby i tabele BEST/2).
- **Backup, zdrowie pojazdu i audyt przedzakupowy (9 narzędzi):**
  - Wykrywanie ENET/DoIP i D-CAN, łączenie z pojazdem, **Golden Backup** (FA + SVT + żywe NCD z manifestem SHA-256), preflight bezpieczeństwa, pełny **Raport Zdrowia Pojazdu** oraz **Audyt Przedzakupowy** (wskaźniki przebiegu, liczniki flashowania, dane powypadkowe ACSM, historia akumulatora).
- **Kokpit Web UI Zero-Write (`127.0.0.1:8765`, PL / EN):**
  - Podgląd pracy AI na żywo, topologia ECU, przeglądarka instrukcji ISTA+ i schematów SVG, wskaźniki telemetrii + eksport CSV, przeglądarka E-Sys Offline oraz panel bezpieczeństwa — **bez żadnych endpointów zapisu**.

---

## Jak działają zabezpieczenia (dlaczego nic nie powinno się zepsuć)

Każda operacja zapisująca cokolwiek do auta przechodzi przez kilka niezależnych warstw działających w trybie **fail-closed** (w razie wątpliwości — blokada):

1. **`SafetyGate` (Python):**
   - Wymaga zmierzonego napięcia akumulatora (`>= 12.2 V` dla kodowania/serwisu, `>= 13.2 V` dla flashowania i operacji security lifecycle), **wyłączonego silnika (`RPM == 0`)** oraz **postoju (`0 km/h`)** ze świeżej telemetrii.
   - **Ochrona DME / DDE (`0x12` / `0x13`):** Sterowniki silnika są domyślnie chronione przed zapisem/flashem/kodowaniem/EDIABAS/ABL.
   - **Golden Backup SHA-256:** Przed zapisem wymagana jest zweryfikowana kopia zapasowa zgodna co do 17-znakowego VIN-u.
   - **Dwuetapowe potwierdzenie (`dry_run=True` → `confirm_plan_hash`):** Domyślnie każde narzędzie robi tylko podgląd (`dry_run`), generując jednorazowy kryptograficzny `plan_hash` powiązany z VIN-em i sumami SHA-256 plików (ochrona przed podmianą plików w locie).
2. **`VehicleBusArbiter` (Arbiter magistrali):**
   - Pilnuje, żeby E-Sys, ISTA+, EDIABAS i UI nigdy nie gadały z autem jednocześnie, wykrywa otwarte aplikacje BMW (`E-Sys.exe`, `ISTAGUI.exe`, `Tool32`), a w razie timeoutu podczas zapisu **zatrzaskuje magistralę w stanie `UNKNOWN` i NIGDY nie zabija (`taskkill`) aktywnego zapisu ECU**.
3. **Niezależne strażniki w workerach natywnych:**
   - **C# `WorkerSafetyGuard`:** Niezależnie weryfikuje każdy mutujący job EDIABAS i konfigurację `TestAutomation.exe` przy użyciu per-procesowego tokena **HMAC-SHA256** oraz ścisłej białej listy komend read-only.
   - **Java 11 PSdZ Worker:** Wymusza symetryczną weryfikację 17-znakowego VIN-u na żywo, parsowanie XML odporne na XXE, atomowy zapis plików, izolację katalogów zapisu oraz **RT-3 fail-closed podpisywanie BTLD** (odmówi zapisu niepodpisanego NCD, jeśli wejściowy plik był podpisany).
4. **Web UI w trybie Zero-Write:**
   - Lokalny kokpit (`127.0.0.1`) nie ma żadnych endpointów zapisu do ECU i automatycznie oddaje magistralę, gdy AI zaczyna pracę.

---

## Wymagania

| Komponent | Zalecana / testowana wersja |
|---|---|
| System | Windows 10 / 11 (64-bit) |
| Python | 3.11+ (64-bit) |
| JDK (do kompilacji workera Java) | JDK 11+ lub 21 (np. Eclipse Temurin) |
| .NET SDK (do kompilacji workera C#) | .NET SDK 8/9 + **.NET Framework 4.8.1 Developer Pack** |
| BMW E-Sys | **25.10** (wymagana lokalna instalacja) |
| BMW PSdZData | **4.62.12** (Lite do kodowania / Full do flashowania) |
| BMW ISTA+ | **4.62.11** (z `SQLiteDBs` i `Testmodule`) |
| EDIABAS | **7.7.3** (wbudowany w ISTA+ lub osobny) |

> **W repozytorium nie ma żadnych własnościowych plików BMW.** Musisz mieć własne lokalne instalacje E-Sys, PSdZData, ISTA+ i EDIABAS.

---

## Szybka instalacja (1 komenda)

```powershell
git clone https://github.com/PolcioHubi/bmw-ai-bridge.git
cd bmw-ai-bridge
.\setup.ps1
```

Skrypt `setup.ps1` automatycznie:
1. Wykrywa lokalne ścieżki do E-Sys, PSdZData, ISTA+ i EDIABAS (albo dopytuje, jeśli masz je w niestandardowym miejscu).
2. Tworzy `.venv` i instaluje pakiet `bmw-ai-bridge`.
3. Kompiluje oba workery natywne (`BmwIstaBridge.exe` dla `.NET 4.8.1 x64` oraz `EsysPsdzWorker.class` dla Java 11 przeciwko Twoim lokalnym plikom `.jar` z E-Sys).
4. Generuje `config/bridge.toml` na bazie `config/bridge.example.toml`.
5. Uruchamia `bridge doctor` i wyświetla gotowy fragment JSON do wklejenia do **Claude Desktop, Cursor, Antigravity lub Codex**.

### Przydatne komendy

```powershell
# Diagnostyka środowiska
.\.venv\Scripts\python.exe -X utf8 -m bmw_ai_bridge.cli doctor

# Uruchomienie serwera MCP (stdio)
.\.venv\Scripts\python.exe -X utf8 -m bmw_ai_bridge.cli serve

# Uruchomienie Kokpitu Web UI Zero-Write (http://127.0.0.1:8765)
.\.venv\Scripts\python.exe -X utf8 -m bmw_ai_bridge.cli ui

# Testy automatyczne
.\.venv\Scripts\pytest.exe -q
```

---

## Źródła danych społecznościowych (Credits)

Repozytorium zawiera wyłącznie otwarte, społecznościowe definicje kodowania (bez żadnych binariów BMW):
- **OpenCAFDMap** (`data/opencafdmap/`) — tabele mapowania CAFD oraz metadane FA/SA z projektu open-source [OpenCAFDMap](https://github.com/d00m2k/OpenCAFDMap) (licencja w `data/opencafdmap/LICENSE`).
- **BMW E-Sys XML Cheat Sheets** (`data/cheatsheets/`) — społecznościowe pliki XML FDL (Almaretto oraz społeczność E-Sys Launcher / BimmerUtility / Bimmerpost — autorzy każdego pliku są zachowani w nagłówkach XML).

---

## Zastrzeżenie (Disclaimer)

Oprogramowanie udostępniane jest w stanie **„TAK JAK JEST” (AS IS)**, bez żadnej gwarancji. Diagnostyka, kodowanie FDL/VO i flashowanie sterowników ECU zawsze wiążą się z ryzykiem. Podczas kodowania i flashowania zawsze używaj stabilizowanego prostownika/zasilacza warsztatowego, sprawdzaj plan z `dry_run=True` przed potwierdzeniem i korzystaj z narzędzia na własną odpowiedzialność.

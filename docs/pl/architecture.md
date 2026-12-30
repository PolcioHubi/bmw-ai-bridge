# Architektura

Ta strona pokazuje osobom rozwijającym BMW AI Bridge, z czego składa się projekt i od czego zacząć.

[Wróć do README](../../README.pl.md) | [English](../architecture.md)

## Całość w skrócie

```mermaid
flowchart LR
    AI["Klient AI"] -->|"MCP przez stdio"| SRV["Serwer MCP (Python)"]
    WEB["Przeglądarka"] -->|"127.0.0.1:8765"| UI["Cockpit (Python, tylko odczyt)"]
    SRV --> KB["Bazy ISTA+, OpenCAFDMap, ściągi"]
    UI --> KB
    SRV --> GUARD["Kontrole bezpieczeństwa i blokada magistrali"]
    UI -->|"wartości na żywo"| GUARD
    GUARD --> JAVA["Worker Java (PSdZ)"]
    GUARD --> BATCH["E-Sys wsadowo"]
    GUARD --> NET["Worker C# (EDIABAS, ISTA+)"]
    JAVA --> CAR["Auto"]
    BATCH --> CAR
    NET --> CAR
```

## Części

- Serwer MCP udostępnia narzędzia, zasoby i prompty. Klient AI uruchamia go poleceniem `bmw-ai-bridge serve` i rozmawia z nim przez standardowe wejście i wyjście.
- Worker Java wczytuje biblioteki PSdZ z Twojego E-Sys. Oblicza, porównuje i zmienia dane kodowania oraz łączy się z autem przez PSdZ.
- Sam E-Sys działa jako program wsadowy do kodowania, flashowania i części odczytów.
- Worker C# wywołuje EDIABAS i programy ISTA+. Jest budowany w wersji 32- lub 64-bitowej, zależnie od zainstalowanej ISTA+.
- Cockpit to osobny proces, uruchamiany poleceniem `bmw-ai-bridge ui`. O tym, co robi asystent, dowiaduje się z plików w `data/audit`. Do wartości na żywo uruchamia własny worker C#, korzysta z tej samej blokady magistrali i wstrzymuje odczyty, gdy pracuje asystent. Nie ma żadnej funkcji zapisu do auta.
- Oba workery to procesy działające przez cały czas. Dostają po jednym komunikacie JSON w linii i tak samo odpowiadają. Komunikaty są opisane w `contracts/worker/`.

## Droga zapisu

1. Narzędzie w `tools/` opisuje operację: cel, pliki, rodzaj ryzyka.
2. `orchestrator/` robi podgląd i pyta `safety/`, czy operacja jest dozwolona. Jeśli tak, plan dostaje jednorazowy kod.
3. Przy właściwym wykonaniu `orchestrator/` zajmuje magistralę przez `arbiter/`, kopiuje pliki, sprawdza wszystko ponownie i zużywa kod.
4. Operację wykonuje worker albo E-Sys. Każdy worker sam sprawdza polecenie i może odmówić.
5. `operation_outcome.py` rozstrzyga, co się stało. Jeśli nie potrafi, `arbiter/` blokuje magistralę.

Każda zasada bezpieczeństwa ma w kodzie jednego właściciela. Wymienia ich tabela „Who decides what” w [AGENTS.md](../../AGENTS.md). Pytaj właściciela, zamiast pisać tę samą zasadę drugi raz. Testy architektury szukają takich kopii.

Te same zasady od strony użytkownika opisuje strona [Bezpieczeństwo](safety.md).

## Foldery

```text
src/bmw_ai_bridge/
  server.py, cli.py, doctor.py   punkty startowe, kontrola środowiska
  tools/                         narzędzia MCP, jeden moduł na temat
  mcp_resources_prompts.py       zasoby i prompty
  server_helpers/                pomoc dla narzędzi: transport, kopie, kodowanie, TAL
  orchestrator/                  podgląd, potwierdzenie, wykonanie
  safety/                        kontrole, kopie, plany, postój auta
  arbiter/                       blokada magistrali wspólna dla wszystkich procesów
  diagnostics/                   odczyt błędów i oceny
  clients/                       E-Sys, worker Java, worker C#, bazy ISTA+
  opencafdmap/, cheatsheets/     odczyt danych społeczności
  mcp_helpers/                   odpowiedzi narzędzi, klasyfikacja jobów
  ui/, ui_static/                Cockpit: serwer i strona
  ui_server.py, ui_events.py     cienkie moduły startowe Cockpitu
  config.py                      ustawienia i progi
  *_policy.py, operation_outcome.py, worker_contract.py   właściciele poszczególnych zasad
workers/
  esys-java/                     worker Java
  ista-dotnet/                   worker C#
contracts/worker/                komunikaty między serwerem a workerami
config/                          bridge.example.toml i Twój bridge.toml
data/                            dane społeczności oraz Twoje kopie, dzienniki i eksporty
tests/                           pytest, w e2e/ testy przeglądarkowe w Go
scripts/                         pomoc do git worktree
```

Importy idą w jedną stronę, od punktów startowych w dół do `config.py` i pozostałych modułów bazowych. `ui/` nie może importować narzędzi, orkiestratora ani `server_helpers/`. Warstwy opisuje [srp-architecture.md](../../.agents/rules/srp-architecture.md).

Pliki BMW, Twój `config/bridge.toml`, kopie i dzienniki nigdy nie trafiają do commitów.

## Środowisko i testy

Uruchom `setup.ps1` tak, jak opisuje README, a potem doinstaluj pakiety deweloperskie:

```powershell
.\.venv\Scripts\pip.exe install -e ".[dev]"
```

Przed commitem uruchom:

```powershell
.\.venv\Scripts\python.exe -m ruff check src tests
.\.venv\Scripts\python.exe -m mypy src
.\.venv\Scripts\python.exe -m pytest -q
```

Pełny zestaw testów wymaga Windows. Ta część działa też na Linuksie i macOS:

```sh
python3 -m pytest -q tests/test_i18n.py tests/test_config_validation.py tests/test_platform_portability.py
```

Testy nie potrzebują auta i nigdy nie mogą się z nim łączyć. Po zmianie zasady bezpieczeństwa uruchom też `python tests/mutation_check.py`. W kopii kodu psuje on po kolei każdą zasadę i sprawdza, czy testy to zauważą.

`setup.ps1` przebudowuje też workery. Osobne polecenia budowania, testy przeglądarkowe i wszystkie zasady projektu są w [AGENTS.md](../../AGENTS.md). Plik powstał dla agentów AI, ale obowiązuje każdego współtwórcę.

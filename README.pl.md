<p align="right"><a href="README.md">English</a> | <strong>Polski</strong></p>

# BMW AI Bridge

BMW AI Bridge pozwala asystentowi AI, na przykład Claude, Cursor albo Codex, korzystać z programów E-Sys, ISTA+ i EDIABAS, które masz już na swoim komputerze z Windows. Pytasz zwykłym językiem, a asystent szuka odpowiedzi w Twojej instalacji albo odczytuje ją z auta.

To narzędzie dla właścicieli i warsztatów, którzy znają już E-Sys lub ISTA. Odczyt sprawdzono na jednym prawdziwym aucie, BMW X1 F48. Zapisu do auta (kodowania, flashowania) nikt jeszcze na prawdziwym aucie nie próbował.

![Panel Cockpit z listą sterowników i ostatnimi wywołaniami asystenta](docs/screenshots/cockpit-overview.png)

<sub>Cockpit, panel tylko do odczytu, z przykładowymi danymi.</sub>

## O co możesz zapytać

Te trzy pytania nie wymagają auta, wystarczą zainstalowane programy:

> Co oznacza kod błędu 8041B6?

Dostajesz opis błędu ze sterowników, które używają tego kodu, oraz dokumenty ISTA, które o nim wspominają. Źródła: pliki sterowników EDIABAS, Twoja baza ISTA+ i dołączona lista błędów OpenCAFDMap.

> Jakim momentem dokręcić śruby przedniego zacisku w F48 i czy potrzebuję nowych?

Dostajesz moment, gwint, informację, czy śruby trzeba wymienić, i listę modeli, których to dotyczy. Źródło: tabele momentów dokręcania w Twojej bazie ISTA+, razem z numerem dokumentu, żeby dało się to sprawdzić.

> Które kodowanie sprawia, że MINI F56 pamięta ostatnie ustawienie start/stop?

Dostajesz sterownik, numer CAFD, nazwę funkcji i wartość do ustawienia. Źródło: dołączone ściągi społeczności (cheat sheets), z podanym autorem wpisu. To notatki innych użytkowników, a nie dane BMW.

Po podłączeniu auta asystent może też odczytać pamięć błędów wszystkich sterowników, pokazać wartości na żywo, przygotować raport o stanie auta i zapisać kopię kodowania. Pełna lista jest w [docs/pl/tools.md](docs/pl/tools.md).

## Instalacja

Potrzebujesz Windows 10 lub 11 (64-bit) oraz własnego, zainstalowanego E-Sys z PSdZData, ISTA+ z EDIABAS albo obu. Jeśli masz tylko jeden z tych programów, zadziała tylko jego część funkcji. Najpierw zainstaluj:

- [Git](https://git-scm.com/downloads) i [Python](https://www.python.org/downloads/) 3.11 lub nowszy, 64-bit
- dla E-Sys: [JDK](https://adoptium.net/) 11 lub nowsze (17 lub nowsze dla E-Sys 26.10)
- dla ISTA+ i EDIABAS: [.NET SDK](https://dotnet.microsoft.com/download) 8 lub 9 oraz [.NET Framework 4.8 Developer Pack](https://dotnet.microsoft.com/download/dotnet-framework/net48)

**1. Uruchom instalator** w PowerShell:

```powershell
git clone https://github.com/PolcioHubi/bmw-ai-bridge.git
cd bmw-ai-bridge
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

Skrypt szuka Twoich programów BMW i prosi o potwierdzenie trzech folderów: E-Sys, PSdZData i ISTA+. Enter przyjmuje podpowiedź. Potem buduje dwa małe programy pomocnicze na podstawie Twojej instalacji, zapisuje ścieżki w `config\bridge.toml` i sprawdza wynik. Nie zmienia niczego w programach BMW. Domyślnie używa angielskiej bazy ISTA; jeśli masz polską, dopisz na końcu polecenia `-Language PLPL`.

**2. Podłącz klienta AI.** Na końcu instalator wypisuje poniższy blok z Twoimi prawdziwymi ścieżkami. Wklej go do ustawień MCP w Claude Desktop (Settings > Developer > Edit Config) albo w Cursorze (`.cursor\mcp.json`) i uruchom klienta ponownie:

```json
{
  "mcpServers": {
    "bmw-ai-bridge": {
      "command": "C:\\sciezka\\do\\bmw-ai-bridge\\.venv\\Scripts\\python.exe",
      "args": ["-X", "utf8", "-m", "bmw_ai_bridge.cli", "--config", "C:\\sciezka\\do\\bmw-ai-bridge\\config\\bridge.toml", "serve"],
      "cwd": "C:\\sciezka\\do\\bmw-ai-bridge"
    }
  }
}
```

W Claude Code uruchom zamiast tego:

```powershell
claude mcp add bmw-ai-bridge --scope user -- "C:\sciezka\do\bmw-ai-bridge\.venv\Scripts\python.exe" -X utf8 -m bmw_ai_bridge.cli --config "C:\sciezka\do\bmw-ai-bridge\config\bridge.toml" serve
```

Inne klienty, także Codex, potrzebują tego samego polecenia i argumentów we własnych ustawieniach MCP.

**3. Sprawdź, czy działa:**

```powershell
.\.venv\Scripts\bmw-ai-bridge.exe doctor
```

Szukaj w wyniku `"healthy": true`. Jeśli jest `false`, wpisy z `"severity": "error"` pokazują, czego brakuje; bez E-Sys albo bez ISTA+ to normalne. Potem zapytaj asystenta: „Co oznacza kod błędu 8041B6? Użyj bmw-ai-bridge.”

Jest też panel w przeglądarce, tylko do odczytu: BMW AI Bridge Cockpit, widoczny na obrazku powyżej. Uruchamia go polecenie `.\.venv\Scripts\bmw-ai-bridge.exe ui --open`. Panel pokazuje, co robi asystent, pozwala przeglądać bazę ISTA i ściągi oraz rysuje wykresy wartości na żywo. Więcej zrzutów: [wartości na żywo](docs/screenshots/cockpit-telemetry.png), [ściągi](docs/screenshots/cockpit-esys-cheatsheets.png).

## Co zostało sprawdzone

- Na prawdziwym aucie: wykrywanie auta i połączenie, odczyt błędów i wartości na żywo, raport o stanie auta, kopie zapasowe i podgląd kodowania. Jedno BMW X1 F48, kabel ENET, E-Sys 25.10 i ISTA+ 4.62.11.
- Tylko na komputerze: E-Sys 22.06, 23.10, 24.04 i 26.10 oraz 32-bitowa ISTA+ 4.39.20.
- Nigdy na prawdziwym aucie: jakikolwiek zapis (kodowanie, flashowanie) i jakikolwiek inny model. Program zna inne modele BMW, MINI i Rolls-Royce, ale nikt nie potwierdził ich działania na aucie.

Szczegóły są w [docs/pl/compatibility.md](docs/pl/compatibility.md). Jeśli Twoja wersja nie działa, otwórz [zgłoszenie o obsługę wersji](https://github.com/PolcioHubi/bmw-ai-bridge/issues/new?template=version_support.md). Raporty z innych aut też są mile widziane.

## Bezpieczeństwo

1. Każdy zapis do auta zaczyna się od podglądu, który niczego nie zmienia. Właściwe wykonanie wymaga kodu z dokładnie tego podglądu; kod działa raz i wygasa po 15 minutach.
2. Przed kodowaniem i flashowaniem program sam mierzy stan auta: co najmniej 12,2 V przy kodowaniu i 13,2 V przy flashowaniu, silnik wyłączony, auto nieruchome. Napięcie i obroty wpisane przez Ciebie lub asystenta nie liczą się jako pomiar.
3. Kodowanie i flashowanie wymagają sprawdzonej kopii zapasowej tego samego VIN, domyślnie nie starszej niż 7 dni.
4. Kodowanie i flashowanie sterowników silnika (adresy 12 i 13) jest zablokowane, dopóki wyraźnie na to nie pozwolisz.
5. Zapis jest odrzucany, gdy otwarty jest E-Sys, ISTA lub Tool32. Jeśli zapis skończy się bez jasnego wyniku, program blokuje dalszą pracę z autem, dopóki nie sprawdzisz jego stanu.

Kod potwierdzenia przekazuje sam asystent, dlatego zostaw w kliencie AI włączone pytanie o zgodę na użycie narzędzia i przeczytaj podgląd, zanim się zgodzisz. Przy każdym zapisie używaj stabilizowanego zasilacza. Dokładne zasady i wyjątki są w [docs/pl/safety.md](docs/pl/safety.md).

Program działa na Twoim komputerze, ale jego odpowiedzi, także VIN, trafiają do usługi AI, z której korzystasz.

## Więcej

- [Wszystkie narzędzia](docs/pl/tools.md), [obsługiwane wersje](docs/pl/compatibility.md), [zasady bezpieczeństwa](docs/pl/safety.md), [budowa programu](docs/pl/architecture.md)
- Dołączone dane społeczności: [OpenCAFDMap](https://github.com/shamair28/OpenCAFDMap) (na [własnej licencji](data/opencafdmap/LICENSE)) oraz ściągi XML do E-Sys autorstwa Almaretto i użytkowników społeczności E-Sys Launcher, BimmerUtility i Bimmerpost. Nazwy autorów zostały w plikach.

## Licencja i zastrzeżenia

[PolyForm Noncommercial 1.0.0](LICENSE): bezpłatnie do użytku prywatnego, edukacyjnego i innego niekomercyjnego. Niezależne warsztaty BMW mogą dostać bezpłatną pisemną zgodę na używanie programu przy autach klientów: wystarczy [założyć zgłoszenie](https://github.com/PolcioHubi/bmw-ai-bridge/issues/new) z nazwą warsztatu. Odsprzedaż programu i oferowanie go jako płatnej usługi są niedozwolone.

Projekt nie jest powiązany z BMW AG ani przez BMW AG wspierany czy zatwierdzony. BMW, MINI, Rolls-Royce, ISTA i E-Sys to nazwy należące do ich właścicieli. Repozytorium nie zawiera oprogramowania ani danych BMW; potrzebujesz własnej, legalnej instalacji.

Program jest udostępniany bez żadnej gwarancji. Kodowanie i flashowanie może uszkodzić sterownik. Używasz go na własną odpowiedzialność.

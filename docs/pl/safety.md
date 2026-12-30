# Bezpieczeństwo

Ta strona wyjaśnia, jakie warunki muszą być spełnione, zanim BMW AI Bridge zapisze coś w aucie, jak przebiega zapis i przed czym kontrole nie ochronią.

[Wróć do README](../../README.pl.md) | [English](../safety.md)

Zapisu nigdy nie sprawdzono na prawdziwym aucie. Poniższe zasady są w kodzie i w jego testach. Nie potwierdził ich jeszcze żaden prawdziwy zapis.

## Co musi być spełnione przed zapisem

Te zasady dotyczą każdego zapisu:

- Widziałeś podgląd i potwierdziłeś dokładnie ten podgląd.
- Program sam przed chwilą zmierzył napięcie akumulatora, obroty silnika, prędkość i pozycję skrzyni. Wartości wpisane przez Ciebie lub asystenta się nie liczą.
- Napięcie jest nie niższe niż minimum z tabeli i nie wyższe niż 15,8 V.
- Silnik jest wyłączony (0 obr./min). Kilka procedur serwisowych wymaga pracującego silnika. Mają one własny dozwolony zakres obrotów.
- Auto stoi (0 km/h) w P lub N.
- VIN jest ten sam w aucie, w podglądzie i w kopii.
- Nie działa żaden inny program BMW, który może używać auta: ISTA+, E-Sys, Tool32, INPA, WinKFP ani NCS Expert.
- Magistrali nie zablokowała wcześniejsza operacja.

Reszta zależy od operacji:

| Operacja | Minimalne napięcie | Pomiar najwyżej sprzed | Kopia |
|---|---|---|---|
| Kasowanie błędów | 10,5 V | 15 s | Niewymagana |
| Funkcja serwisowa | 12,2 V | 15 s | Niewymagana |
| Kodowanie | 12,2 V | 15 s | FA, SVT i oryginalne NCD każdego kodowanego sterownika |
| Kody aktywacyjne (FSC) | 12,2 V | 15 s | Dowolna sprawdzona kopia tego auta |
| Flashowanie, zapis zamówienia pojazdu, funkcje zabezpieczeń | 13,2 V | 10 s | FA i SVT |

Kopia jest ważna 168 godzin (7 dni). Musi być zrobiona tym programem na tym komputerze, a jej pliki muszą być niezmienione. Klucz, którym program podpisuje kopie, leży w folderze `data`, więc nie rozdzielaj zawartości tego folderu.

Jeśli prędkości lub pozycji skrzyni nie da się zmierzyć, możesz potwierdzić ręcznie, że auto stoi w P lub N z zaciągniętym hamulcem postojowym. To wystarczy do kodowania i flashowania. Przy funkcjach hamulców, układu kierowniczego, skrzyni, poduszek powietrznych i komputerów nadwozia oraz przy restarcie sterowników wartości muszą być zmierzone, a Ty i tak musisz potwierdzić postój. Auto bez automatycznej skrzyni nie potrzebuje odczytu pozycji, jeśli zmierzono prędkość 0 km/h. Dwa sprzeczne odczyty pozycji skrzyni zawsze zatrzymują zapis.

### Sterowniki silnika

Sterowniki silnika pod adresami `0x12` i `0x13` są zablokowane dla kodowania, flashowania, kodów aktywacyjnych, funkcji zabezpieczeń i funkcji serwisowych. Zablokowane są też sterowniki silnika wykryte pod inną nazwą. Bez odblokowania można zrobić dwie rzeczy: zarejestrować nowy akumulator i skasować błędy.

## Przebieg krok po kroku

1. Asystent łączy się z autem i robi kopię.
2. Wywołuje narzędzie zapisu. Bez `dry_run=false` powstaje tylko podgląd: co się zmieni, które kontrole przechodzą, a które nie.
3. Jeśli wszystkie kontrole przejdą, podgląd zawiera kod potwierdzenia (`plan_hash`). Kod działa raz, przez 15 minut i tylko do restartu serwera.
4. Czytasz podgląd i zgadzasz się albo nie.
5. Asystent łączy się ponownie, żeby odświeżyć pomiary, i wywołuje narzędzie z `dry_run=false` oraz kodem.
6. Program rezerwuje magistralę, sprawdza wszystko jeszcze raz i porównuje pliki z tymi z podglądu. Jeśli zmienił się plik, parametr lub VIN, przerywa.
7. Zapis trwa. W tym czasie z magistrali nie korzysta żadne inne narzędzie ani Cockpit.
8. Po kodowaniu program odczytuje dane kodowania i je porównuje.
9. Wynik trafia do dziennika w `data/audit`. Jeśli jest niejasny, magistrala zostaje zablokowana.

Program nie powtarza nieudanego zapisu i sam nie przywraca kopii.

Jeśli trzeba zatrzymać flashowanie uruchomione przez serwer E-Sys, `esys_ecu_advanced` ma polecenie `server_abort_tal`. Pomija ono pomiary, ale nadal wymaga podglądu i jego kodu. E-Sys może jeszcze przez chwilę zapisywać, dlatego potem sprawdź sterowniki.

## Gdy magistrala jest zablokowana

Zablokowana magistrala oznacza, że program nie wie, jak skończyła się ostatnia operacja. Sterownik mógł dostać wszystko, część albo nic. Typowe przyczyny to zerwane połączenie, brak odpowiedzi sterownika, awaria serwera albo przebieg przez ISTA+, która nie podaje swojego wyniku.

Dopóki blokada trwa, program w ogóle nie komunikuje się z autem, nawet po to, żeby coś odczytać. Blokada przetrwa restart serwera i komputera. Jest zapisana w `%PROGRAMDATA%\bmw-ai-bridge\bus_state.json`. Nie usuwaj tego pliku, żeby pozbyć się blokady.

Żeby ją zwolnić:

1. Nie powtarzaj operacji. Zostaw podłączony zasilacz i nie wyłączaj zapłonu, dopóki coś może jeszcze zapisywać.
2. Poproś asystenta o stan magistrali: `vehicle_safety_preflight` z `action="bus_status"`. Zobaczysz operację, która wywołała blokadę.
3. Poczekaj, aż ten proces się skończy. Program nie zabija trwającego zapisu.
4. Sprawdź sterownik w ISTA+ lub E-Sys: czy odpowiada, jakie ma oprogramowanie i kodowanie, jakie błędy zapisał.
5. Zamknij ISTA+ i E-Sys.
6. Powiedz asystentowi, że auto jest sprawdzone i chcesz zwolnić blokadę: `vehicle_safety_preflight` z `action="clear_unresolved_bus_state"` i `operator_verified_ecu_state=true`.

Jeśli jakiś proces BMW jeszcze działa, program odmówi i poda jego nazwę. Nie potrafi jednak ocenić, czy naprawdę sprawdziłeś auto. Wierzy Ci na słowo.

Otwarte połączenie serwera E-Sys też zajmuje magistralę, ale nie jest to błąd. Zamknij je przez `esys_ecu_advanced` z poleceniem `server_close`.

## Przed czym kontrole nie ochronią

- Przed złą decyzją. Program nie wie, czy dana wartość kodowania ma sens w Twoim aucie.
- Przed akumulatorem, który padnie w trakcie zapisu. Napięcie jest mierzone przed zapisem, nie podczas niego. Podłącz stabilizowany zasilacz, do flashowania od 40 do 50 A lub mocniejszy.
- Przed awarią kabla, sieci lub komputera w trakcie zapisu. Wyłącz usypianie i aktualizacje Windows.
- Przed utratą oprogramowania sterownika. Kopia zawiera zamówienie pojazdu, listę sterowników i dane kodowania. Nie zawiera oprogramowania sterowników, więc nie cofnie flashowania.
- Przed kodowaniem w ramach flashowania. TAL, który przy okazji koduje sterowniki, nie wymaga ich oryginalnych plików NCD w kopii. Zrób kopię z plikami kodowania sam (`include_ncds=true`).
- Przed źle zapisanym zamówieniem pojazdu. Po zapisie FA program go nie odczytuje. Odczytaj je ponownie przez `esys_read_vcm`.
- Przed błędami w danych społeczności. Nazwy z OpenCAFDMap i ściągi pochodzą od innych właścicieli i mogą nie pasować do Twojej wersji.
- Przed innymi programami. Blokada działa tylko w BMW AI Bridge. Program wykrywa wymienione wyżej programy BMW, ale nie każde narzędzie, które może używać kabla.

## Zmiana progów

Progi są w `config/bridge.toml`, w sekcji `[safety]`. Po zmianie uruchom ponownie klienta MCP, bo plik jest czytany przy starcie. Obowiązujące progi pokazuje zasób `bmw://config/safety`.

| Ustawienie | Domyślnie | Dozwolone |
|---|---|---|
| `min_voltage_coding_v` | 12.2 | od 12.2 do 15.8 |
| `min_voltage_flash_v` | 13.2 | od 13.2 do 15.8, nie mniej niż przy kodowaniu |
| `telemetry_max_age_seconds` | 15 | od 0.5 do 30. Flashowanie i funkcje zabezpieczeń nigdy nie przyjmą więcej niż 10 |
| `backup_max_age_hours` | 168 | 1 lub więcej |
| `protect_dme` | true | false odblokowuje sterowniki silnika dla każdego wywołania |
| `protect_dme_addresses_hex` | `["12", "13"]` | Dopisz inne adresy, żeby też je zablokować. 12 i 13 pozostają zablokowane, nawet jeśli ich nie wpiszesz |
| `require_golden_backup` | true | false pozwala zapisywać bez kopii |
| `require_engine_off` | true | false pozwala zapisywać przy pracującym silniku |
| `require_measured_telemetry_for_live_writes` | true | false przyjmuje wartości wpisane ręcznie |
| `block_writes_on_external_bus_holders` | true | false pozwala zapisywać, gdy działa inny program BMW |

Progi napięcia możesz podnieść, ale nie obniżyć poniżej domyślnych. Podglądu nie da się wyłączyć: z `default_dry_run = false` program się nie uruchomi.

Żeby odblokować sterownik silnika tylko dla jednej operacji, powiedz to asystentowi. Ustawi wtedy `allow_dme_flash=true` dla tego wywołania. To lepsze niż `protect_dme = false`, które działa, dopóki go nie cofniesz.

Każde `false` w tej tabeli usuwa jedno zabezpieczenie. Do odczytów i podglądów żadne z nich nie jest potrzebne.

# Narzędzia

Ta strona wymienia wszystko, co asystent AI może wywołać przez BMW AI Bridge, i mówi, czego dotyka każde wywołanie.

[Wróć do README](../../README.pl.md) | [English](../tools.md)

Tych narzędzi nie wywołujesz sam. Zadajesz pytanie, a asystent wybiera, czego użyć. Lista pokazuje, co potrafi i co właśnie zamierza zrobić.

W ostatniej kolumnie tabel są cztery określenia:

- PC, odczyt: czyta pliki i bazy danych na tym komputerze.
- PC, zapis: tworzy też lub zmienia pliki albo ustawienia na tym komputerze.
- Auto, odczyt: pyta auto o dane i niczego w nim nie zmienia.
- Może zmienić auto: może zapisywać do sterowników, uruchamiać w nich funkcje albo kasować ich pamięć.

Narzędzie, które może zmienić auto, domyślnie tworzy tylko podgląd. Właściwe wykonanie wymaga drugiego wywołania z kodem potwierdzenia z tego podglądu. Zasady opisuje strona [Bezpieczeństwo](safety.md).

Klient MCP może pytać o zgodę częściej, niż wynika z tej listy. Widzi jedno oznaczenie na narzędzie, a ono opisuje najdalej idącą rzecz, jaką narzędzie potrafi zrobić.

## Konfiguracja i połączenie

| Narzędzie | Co robi | Czego dotyka |
|---|---|---|
| `bridge_doctor` | Sprawdza E-Sys, PSdZData, ISTA+, EDIABAS, workery, uruchomione programy BMW i stan magistrali. | PC, odczyt |
| `bridge_setup` | Ustawia opcje programowania w ISTA+ i interfejs (ENET, ICOM lub D-CAN), może też podpiąć PSdZData do ISTA. | PC, zapis |
| `vehicle_discover_enet` | Szuka auta w sieci i wypisuje kable USB K+DCAN. | Auto, odczyt |
| `vehicle_connect` | Łączy się i odczytuje VIN, napięcie akumulatora, obroty silnika, prędkość i pozycję skrzyni. | Auto, odczyt |

## Sprawdzenie auta i szukanie usterki

| Narzędzie | Co robi | Czego dotyka |
|---|---|---|
| `vehicle_health_report` | Odczytuje błędy ze wszystkich sterowników oraz dane akumulatora, serwisu i silnika, a potem zapisuje raport. | Auto, odczyt; PC, zapis |
| `vehicle_pre_purchase_audit` | Sprawdza używane auto: VIN i przebieg w kilku sterownikach, dane po kolizji, liczniki programowania, historię akumulatora. Zapisuje raport. | Auto, odczyt; PC, zapis |
| `ista_vehicle_test` | Odpytuje sterowniki i ich pamięci błędów. | Auto, odczyt |
| `ediabas_live_telemetry` | Zbiera wartości na żywo, na przykład temperatury, ciśnienia i napięcia, i zapisuje je, jeśli nie poprosisz inaczej. | Auto, odczyt; PC, zapis |
| `ista_vin_decode` | Rozszyfrowuje VIN bez auta. | PC, odczyt |
| `ista_fault_lookup` | Objaśnia kod błędu na podstawie ISTA+, plików EDIABAS i OpenCAFDMap. | PC, odczyt |
| `ista_calculate_test_plan` | Znajduje dokumenty i moduły testowe ISTA pasujące do podanych kodów błędów. | PC, odczyt |
| `ediabas_clear_faults` | Odczytuje pamięć błędów, kasuje ją i odczytuje ponownie. | Może zmienić auto |

## Informacje naprawcze z ISTA+

| Narzędzie | Co robi | Czego dotyka |
|---|---|---|
| `ista_search_documents` | Przeszukuje instrukcje napraw, schematy, dane techniczne i inne dokumenty ISTA+. | PC, odczyt |
| `ista_get_document` | Otwiera jeden dokument i może wyeksportować jego tekst, rysunki i zdjęcia. | PC, zapis |
| `ista_wiring_diagram` | Znajduje schematy elektryczne, opisy pinów i widoki wtyczek, może też wyeksportować schemat. | PC, zapis |
| `ista_component_lookup` | Zbiera to, co ISTA+ wie o elemencie, wtyczce lub bezpieczniku, i może zaznaczyć go na schemacie. | PC, zapis |
| `ista_torques_and_specs` | Znajduje momenty dokręcania, płyny i pojemności. | PC, odczyt |

## Funkcje serwisowe i joby EDIABAS

| Narzędzie | Co robi | Czego dotyka |
|---|---|---|
| `ista_service_functions_list` | Wypisuje zainstalowane moduły testowe ISTA+ (ABL) i procedury serwisowe, które ten program umie wykonać. | PC, odczyt |
| `ista_abl_session` | Pokazuje zawartość modułów testowych ISTA+, wykonuje procedury serwisowe, na przykład rejestrację akumulatora, i restartuje sterowniki. | Może zmienić auto |
| `ista_test_automation_workflow` | Przygotowuje zadania ISTA TestAutomation, uruchamia te, które tylko czytają, i odczytuje ich raporty. Zadania zmieniającego auto nie uruchomi. | Auto, odczyt; PC, zapis |
| `ediabas_sgbd_catalog` | Przeszukuje zainstalowane pliki EDIABAS (`.prg`, `.grp`) i wypisuje ich joby. | PC, odczyt |
| `ediabas_sgbd_inspect_deep` | Pokazuje argumenty, wyniki i tabele pliku EDIABAS, podobnie jak Tool32. | PC, odczyt |
| `ediabas_run_job` | Wykonuje jeden job EDIABAS. Joby, które tylko czytają, działają od razu, pozostałe wymagają podglądu. | Może zmienić auto |

Automatyzacja ISTA nie potrafi uruchomić dowolnego wskazanego modułu testowego, dlatego `ista_abl_session` może obejrzeć znacznie więcej modułów, niż umie wykonać. Wykonać umie te procedury, które `ista_service_functions_list` podaje jako serwisowe.

## Przygotowanie kodowania

| Narzędzie | Co robi | Czego dotyka |
|---|---|---|
| `esys_cafd_inspect_search` | Przeszukuje i dekoduje pliki CAFD i NCD, z czytelnymi nazwami parametrów z OpenCAFDMap. Może też odczytać aktualne NCD z auta. | Auto, odczyt; PC, zapis |
| `esys_fdl_patch_ncd` | Zmienia wartości kodowania w pliku NCD na tym komputerze, ręcznie albo ze ściągi (cheat sheet). Nigdy nie łączy się z autem. | PC, zapis |
| `esys_diff_compare` | Porównuje dwa pliki NCD, FA lub SVT albo pokazuje, co zrobiłby TAL. | PC, odczyt |
| `esys_coding_plan_diff` | Pokazuje, które wartości kodowania zmieniłyby się przy innym zamówieniu pojazdu (FA). | PC, odczyt |
| `esys_kis_explorer` | Wyszukuje w PSdZData I-Stepy, oprogramowanie i pasujące CAFD. Jedna z akcji pyta auto o stan sterowników. | PC, odczyt; auto, odczyt |
| `esys_svt_tal_calculate` | Oblicza stan docelowy (SVT) i listę zadań (TAL) do kodowania lub flashowania. Może też zapisać i przywrócić dane indywidualne (IDR) sterowników. | PC, zapis; może zmienić auto |
| `ista_measures_plan` | Oblicza plan programowania i zapisuje go jako XML. | PC, zapis |

## Kopia i kontrola przed zapisem

| Narzędzie | Co robi | Czego dotyka |
|---|---|---|
| `vehicle_snapshot_backup` | Zapisuje zamówienie pojazdu (FA), listę sterowników (SVT) i na życzenie pliki kodowania (NCD). | Auto, odczyt; PC, zapis |
| `vehicle_backups_manage` | Wypisuje i sprawdza kopie oraz podaje kroki powrotu do wybranej. | PC, odczyt |
| `vehicle_safety_preflight` | Mówi, czy zapis byłby teraz dozwolony, a jeśli nie, to dlaczego. Unieważnia też plany i zwalnia zablokowaną magistralę. | PC, zapis |

## Zapis do auta

| Narzędzie | Co robi | Czego dotyka |
|---|---|---|
| `esys_read_vcm` | Odczytuje z auta zamówienie pojazdu, I-Step i SVT. Może je też zapisać. | Może zmienić auto |
| `esys_fa_edit` | Edytuje zamówienie pojazdu w pliku i może zapisać je do auta. | Może zmienić auto |
| `esys_coding_execute` | Koduje sterownik według zamówienia pojazdu albo z pliku NCD. | Może zmienić auto |
| `esys_tal_execute` | Wykonuje TAL, w tym flashowanie sterowników. | Może zmienić auto |
| `esys_fsc_swt` | Pokazuje kody aktywacyjne (FSC) i zarządza nimi. | Może zmienić auto |
| `esys_secure_diagnostics` | Pokazuje stan zabezpieczeń, certyfikaty i tokeny. Kilka chronionych akcji je zmienia. | Może zmienić auto |
| `esys_ecu_advanced` | Wykonuje inne polecenia wsadowe E-Sys i steruje jego serwerem wsadowym. | Może zmienić auto |

Nikt jeszcze nie zapisał tym programem niczego w prawdziwym aucie. Zobacz [Zgodność](compatibility.md#co-sprawdzono-na-prawdziwym-aucie).

## Zasoby

Zasoby to strony tylko do odczytu, które klient może wczytać bez wywoływania narzędzia.

| Adres | Zawartość |
|---|---|
| `bmw://status/health` | Stan programów BMW, workerów i dysku |
| `bmw://status/bus` | Kto używa magistrali, ostatnie pomiary i uruchomione programy BMW |
| `bmw://config/safety` | Obowiązujące progi bezpieczeństwa |
| `bmw://vehicle/platforms` | Znane serie modeli, ich sterowniki i zainstalowane PSdZData |
| `bmw://vehicle/presets` | Procedury serwisowe, zestawy danych na żywo, gotowe kodowania i ściągi |
| `bmw://vehicle/f48/ecus` | Sterowniki BMW X1 F48 |
| `bmw://vehicle/f48/presets` | Procedury i gotowe zestawy dla F48 |
| `bmw://esys/batch-catalog` | Polecenia wsadowe E-Sys i kody zakończenia |
| `bmw://audit/recent` | Ostatnie wpisy dziennika operacji |
| `bmw://backups/{vin}` | Kopie jednego auta |

## Prompty

Prompty to gotowe opisy zadań. Wiele klientów pokazuje je jako polecenia. W niektórych nazwach jest model auta, ale same instrukcje nie są do niego ograniczone.

| Prompt | Zadanie |
|---|---|
| `f48_full_diagnostics` | Połączyć się, odczytać wszystkie błędy i ułożyć z nich plan działania |
| `safe_fdl_coding` | Zmienić pojedyncze wartości kodowania, od kopii do potwierdzonego zapisu |
| `retrofit_vo_coding` | Dodać lub usunąć wyposażenie w zamówieniu pojazdu i zakodować zależne sterowniki |
| `battery_replacement_f48` | Zarejestrować nowy akumulator 12 V |
| `aisin_atf_and_haldex_service_f48` | Wymienić olej w skrzyni i w napędzie na cztery koła |
| `fault_root_cause_analysis` | Zbadać kody błędów z pomocą dokumentów ISTA+, schematów i momentów dokręcania |

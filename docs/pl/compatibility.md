# Zgodność

Ta strona pomaga ocenić, czy BMW AI Bridge zadziała z Twoim autem, interfejsem i wersjami programów BMW.

[Wróć do README](../../README.pl.md) | [English](../compatibility.md)

W tabelach używamy takich określeń:

- Prawdziwe auto: sprawdzone na aucie autora.
- Tylko PC: zbudowane i uruchomione z tą wersją na komputerze, bez auta.
- Zgłoszenie użytkownika: ktoś inny potwierdził, że działa.
- Niesprawdzone: powinno działać, ale nikt tego nie potwierdził.
- Nieobsługiwane: nie działa.

## Co sprawdzono na prawdziwym aucie

Jedno auto: BMW X1 F48 (xDrive28i) po ENET, z E-Sys 25.10, PSdZData 4.62.12, ISTA+ 4.62.11 i EDIABAS 7.7.3.

Na tym aucie zadziałało:

- połączenie oraz odczyt VIN, napięcia, obrotów i pozycji skrzyni,
- raport o stanie auta, dane na żywo podczas jazdy i kontrola przed zakupem,
- odczyt zamówienia pojazdu, I-Step i listy sterowników przez E-Sys,
- pełna kopia z plikami kodowania,
- podgląd kodowania oraz odmowa zapisu, gdy akumulator miał poniżej 12,2 V.

Zapisu nigdy nie sprawdzono na prawdziwym aucie. Dotyczy to kodowania, flashowania i zapisu zamówienia pojazdu. Jeśli to zrobisz, będziesz pierwszy.

Program zna też inne serie BMW, MINI, Rolls-Royce i BMW Motorrad. Żadnej z nich nie sprawdzono na prawdziwym pojeździe.

## E-Sys

| Wersja | Stan | Co warto wiedzieć |
|---|---|---|
| 25.10 | Prawdziwe auto | Wersja wzorcowa |
| 26.10.01 | Tylko PC | Wymaga JDK 17 lub nowszego |
| 24.04.00 | Tylko PC | |
| 23.10.00 | Tylko PC | |
| 22.06 i inne 22.x | Tylko PC, zgłoszenie użytkownika | Brakuje nowszych funkcji zabezpieczeń |
| od 3.27 do 3.40 | Nieobsługiwane | ISTA+, EDIABAS, dane na żywo, Cockpit i tabele CAFD offline nadal działają |

Jeśli Twoja wersja E-Sys nie ma jakiegoś polecenia, narzędzie o tym powie i go nie uruchomi.

Secure Coding 2.0 (NCD 2.0) nie działa w żadnej wersji. Takie sterowniki przyjmują tylko dane kodowania podpisane online przez BMW.

## ISTA+ i EDIABAS

| Wersja | Stan | Co warto wiedzieć |
|---|---|---|
| ISTA+ 4.62.11 z EDIABAS 7.7.3 | Prawdziwe auto | Wersja wzorcowa, 64-bitowa |
| ISTA+ 4.57.21 | Zgłoszenie użytkownika | W jednym warsztacie `doctor` nie znajduje problemów |
| ISTA+ od 4.57.30 do 4.61.40 | Niesprawdzone | Ta sama 64-bitowa generacja co wersja wzorcowa |
| ISTA+ 4.39.20 Standalone z EDIABAS 7.3.0 | Tylko PC | 32-bitowa. `setup.ps1` sam to wykrywa i buduje 32-bitowy worker |

ISTA+ nie zapisuje w swoim raporcie, który moduł testowy się wykonał i jak się skończył. Dlatego przebieg przez ISTA, który zmienia auto, kończy się wynikiem nieznanym i blokadą magistrali, nawet jeśli wszystko poszło dobrze. Co wtedy zrobić, opisuje strona [Bezpieczeństwo](safety.md#gdy-magistrala-jest-zablokowana).

## PSdZData

Wersja wzorcowa to 4.62.12. Do kodowania wystarczy wersja Lite. Flashowanie wymaga wersji Full.

## Interfejsy

| Interfejs | Stan | Do czego się nadaje |
|---|---|---|
| Kabel ENET | Prawdziwe auto | Do wszystkiego, także do E-Sys |
| ICOM | Niesprawdzony na aucie | EDIABAS, ISTA+ i E-Sys |
| Kabel USB K+DCAN | Niesprawdzony na aucie | Tylko EDIABAS. E-Sys go nie obsługuje |

## Sterowniki, z których brakuje danych

Zapis wymaga zmierzonych obrotów silnika i pozycji skrzyni. Niektóre sterowniki nie podają tych wartości pod żadną nazwą, o którą pyta program. Tę listę sprawdzono na plikach EDIABAS z ISTA+ 4.62.11. Nie jest kompletna. Nazwy są takie jak w odpowiedzi `vehicle_connect`.

- Obrotów nie podają MS_S65, MSS60 i N73H_R0 ani sterowniki silników elektrycznych EDME82, EDMEI1 i EDMEM12. Jeśli auto nie ma innego źródła tej wartości, program odmówi każdego zapisu, także kasowania błędów.
- Pozycji skrzyni nie podają GSB233, DKG_10 i DKG_90. Przy kodowaniu i flashowaniu możesz potwierdzić ręcznie, że auto stoi w P lub N z zaciągniętym hamulcem postojowym. Funkcje hamulców, układu kierowniczego, skrzyni, poduszek powietrznych i komputerów nadwozia pozostają zablokowane.
- Przebiegu zapisanego w skrzyni nie podają GSB233, DKG_10, DKG_90, GSAW01, GSMA02PL, GSMA02PU i GSMA02QZ. Kontrola przed zakupem porównuje wtedy mniej źródeł i o tym informuje.

## Czego potrzeba do zbudowania

`setup.ps1` buduje dwa małe programy pomocnicze, korzystając z Twojej instalacji BMW.

| Składnik | Wymaganie |
|---|---|
| Windows | 10 lub 11, 64-bitowy |
| Python | 3.11 lub nowszy, 64-bitowy |
| JDK | 11 lub nowszy, dla E-Sys 26.10 od 17 wzwyż |
| .NET | SDK 8 lub 9 oraz .NET Framework 4.8 Developer Pack |
| Programy BMW | Własne E-Sys, PSdZData, ISTA+ i EDIABAS |

Jeśli nie masz E-Sys, część ISTA+ i EDIABAS nadal działa. Odwrotnie jest tak samo.

## Zgłoś swoją wersję

Najbardziej pomaga informacja z innego auta lub innej wersji. Otwórz [zgłoszenie dotyczące wersji](https://github.com/PolcioHubi/bmw-ai-bridge/issues/new?template=version_support.md), wklej błąd jako tekst i dołącz `compat_report.txt`, który opisuje szablon. Usuń z tekstu swój VIN. Nie dołączaj plików BMW (`.jar`, `.dll`, `.exe`, `.sqlite`).

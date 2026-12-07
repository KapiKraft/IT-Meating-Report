
# Raport IT – Monitoring infrastruktury i bezpieczeństwa

## 1. Opis projektu

Projekt jest aplikacją napisaną w języku Python, której zadaniem jest automatyczne przygotowywanie raportów dla działu IT.

Raport zawiera informacje o aktualnym stanie infrastruktury serwerowej oraz zdarzeniach związanych z bezpieczeństwem systemów informatycznych.

Aplikacja pobiera dane z dwóch głównych źródeł:

- **Zabbix** – informacje o problemach infrastrukturalnych, stanie serwerów, usługach, dyskach i zasobach systemowych.
- **Wazuh** – alerty bezpieczeństwa dotyczące m.in. systemów Windows, Active Directory, Microsoft 365, VPN oraz innych monitorowanych usług.

Pobrane dane są filtrowane, klasyfikowane i zapisywane w lokalnej bazie SQLite. Następnie na ich podstawie generowany jest raport w formacie HTML.

Docelowo raport ma być wysyłany automatycznie pocztą elektroniczną do wskazanych pracowników.

---

## 2. Główne funkcjonalności

### 2.1. Integracja z Zabbix

Aplikacja komunikuje się z API Zabbixa w celu pobrania aktywnych problemów infrastrukturalnych.

Zakres funkcjonalności:

- Pobieranie aktywnych triggerów.
- Pobieranie informacji o hostach i problemach.
- Klasyfikowanie problemów według kategorii:
  - Dyski i storage.
  - Backupy.
  - Sieć.
  - Usługi.
  - Agenty i monitoring.
  - Inne.
- Filtrowanie wybranych systemów, które nie powinny pojawiać się w raporcie.
- Sortowanie problemów według poziomu ważności.
- Określanie czasu trwania problemów.
- Rozpoznawanie nowych i wcześniej wykrytych problemów.

### 2.2. Integracja z Wazuh

Aplikacja pobiera alerty z Wazuh Indexer wykorzystującego API OpenSearch.

Uwzględniane są przede wszystkim:

- Zdarzenia dotyczące kont użytkowników.
- Zmiany uprawnień i członkostwa w grupach.
- Zdarzenia Microsoft 365 / Microsoft Entra.
- Czyszczenie dzienników zdarzeń.
- Nieudane próby logowania.
- Podejrzane reguły skrzynek pocztowych.
- Wybrane reguły niestandardowe dotyczące VPN, FortiGate, Windows, FIM i usług WWW.
- Pozostałe alerty o wysokim poziomie ważności.

Dodatkowo aplikacja:
- Filtruje nieistotne zdarzenia i rutynowe skanowania.
- Rozpoznaje wybrane typy zdarzeń Windows i Microsoft 365.
- Przygotowuje czytelne opisy zdarzeń.
- Sortuje alerty według poziomu ważności.
- Rozpoznaje nowe i wcześniej wykryte alerty.

**Uwaga:** Mechanizm grupowania alertów Wazuh został zaimplementowany w osobnym module, ale na obecnym etapie jego wyniki nie są jeszcze wykorzystywane do prezentacji w raporcie HTML.

### 2.3. Historia zdarzeń

Aplikacja wykorzystuje lokalną bazę danych SQLite do przechowywania historii wykrytych problemów i alertów.

Dzięki temu możliwe jest:

- Rozpoznawanie nowych zdarzeń.
- Odróżnianie nowych alertów od wcześniej znanych.
- Zapamiętywanie daty pierwszego wykrycia.
- Obliczanie czasu od pierwszego wykrycia.
- Aktualizowanie informacji o ostatnim wystąpieniu zdarzenia.

Baza danych jest przechowywana w pliku:

`data/report_history.sqlite3`

### 2.4. Generowanie raportu HTML

Raport generowany jest przy wykorzystaniu biblioteki Jinja2.

Zawiera dwie główne sekcje:

1. **Infrastruktura – Zabbix**
   - Kategoria problemu.
   - Nazwa hosta.
   - Opis problemu.
   - Poziom ważności.
   - Czas trwania.
   - Informacja o potwierdzeniu problemu.
   - Status nowego lub znanego problemu.

2. **Bezpieczeństwo – Wazuh**
   - Status alertu.
   - Kategoria zdarzenia.
   - Opis zdarzenia.
   - Poziom ważności.
   - Czas wystąpienia.
   - Data pierwszego wykrycia.

Raport zapisywany jest domyślnie w lokalizacji:

`data/report.html`

---

## 3. Struktura projektu

```text
projekt/
│
├── app/
│   ├── __init__.py
│   ├── config.py
│   ├── email_sender.py
│   ├── filters.py
│   ├── live_check.py
│   ├── main.py
│   ├── security_filters.py
│   ├── security_groups.py
│   ├── storage.py
│   ├── report.py
│   ├── zabbix_client.py
│   └── wazuh_client.py
│
├── templates/
│   └── report.html
│
├── tests/
│   ├── fixtures/
│   │   ├── zabbix_problems.json
│   │   └── wazuh_alerts.json
│   ├── test_security_groups.py
│   └── test_storage.py
│
├── data/
│   ├── report.html
│   └── report_history.sqlite3
│
├── .env
├── .env.example
├── .gitignore
├── requirements.txt
├── README.md
│
└── check_wazuh_alerts.py
```

*Struktura przedstawia główne pliki projektu. Poszczególne elementy mogą być rozszerzane w trakcie dalszego rozwoju aplikacji.*

---

## 4. Wykorzystywane technologie i biblioteki

| Technologia | Zastosowanie |
|---|---|
| Python 3.10+ | Główny język programowania |
| Requests | Komunikacja HTTP z API |
| Zabbix API | Pobieranie problemów infrastrukturalnych |
| Wazuh Indexer / OpenSearch | Pobieranie alertów bezpieczeństwa |
| SQLite | Przechowywanie historii zdarzeń |
| Jinja2 | Generowanie raportów HTML |
| python-dotenv | Odczytywanie konfiguracji z `.env` |
| pytest | Testy jednostkowe |

---

## 5. Instalacja i konfiguracja

### 5.1. Wymagania

Do uruchomienia aplikacji wymagane są:

- Python 3.10 lub nowszy.
- Dostęp do API Zabbixa.
- Dostęp do Wazuh Indexer.
- Dane uwierzytelniające do obu systemów.
- Dostęp do sieci, w której znajdują się monitorowane usługi.

### 5.2. Instalacja zależności

Utworzenie środowiska wirtualnego:

```bash
python -m venv venv
```

Aktywacja środowiska w systemie Windows:

```bash
venv\Scripts\activate
```

Instalacja wymaganych bibliotek:

```bash
pip install -r requirements.txt
```

### 5.3. Konfiguracja pliku .env

W głównym katalogu projektu należy utworzyć plik `.env`.

Przykładowa konfiguracja:

```env
# Zabbix
ZABBIX_URL=http://10.156.0.15:8080/api_jsonrpc.php
ZABBIX_USER=api_praktykant_report
ZABBIX_PASSWORD=#Hasło do Zabixa
ZABBIX_API_TOKEN=#Token do Zabixa
ZABBIX_TOKEN_NAME=praktkant-report-token-20261013-123220
# Wazuh / OpenSearch
WAZUH_INDEXER_URL=https://wazuh.indexer:9200
WAZUH_INDEXER_USER=internreport
WAZUH_INDEXER_PASSWORD=#Hasło do Wazuha
WAZUH_INDEX_PATTERNS=wazuh-alerts-*,wazuh-states-*
WAZUH_CA_BUNDLE=C:\certyfikaty\wazuh-root-ca.pem
# Ustawienia raportu
WAZUH_VERIFY_TLS=false
REPORT_LOOKBACK_HOURS=24
# Ustawienia skrzynki pocztowej
SMTP_HOST=smtp.office365.com
SMTP_PORT=587
SMTP_USER=powiadomienia@nfmgroup.pl
SMTP_PASSWORD=#Hasło do skrzynki
SMTP_FROM=powiadomienia@nfmgroup.pl
SMTP_TO=#Mail odbiorcy
```

**Ważne:**
- `WAZUH_VERIFY_TLS` określa, czy weryfikowany jest certyfikat TLS.
- `WAZUH_CA_BUNDLE` pozwala wskazać ścieżkę do własnego certyfikatu CA.
- `REPORT_LOOKBACK_HOURS` określa przedział czasowy pobierania alertów Wazuh.

Pliku `.env` nie należy umieszczać w repozytorium Git, ponieważ zawiera poufne dane dostępowe.

---

## 6. Uruchamianie aplikacji

### 6.1. Generowanie raportu z rzeczywistych danych

Podstawowe uruchomienie:

```bash
python main.py
```

Aplikacja:
1. Odczytuje konfigurację.
2. Łączy się z Zabbixem.
3. Pobiera aktywne problemy.
4. Łączy się z Wazuh Indexer.
5. Pobiera alerty bezpieczeństwa.
6. Przetwarza i filtruje dane.
7. Aktualizuje lokalną historię.
8. Generuje raport HTML.

### 6.2. Tryb testowy

Uruchomienie z lokalnymi danymi testowymi:

```bash
python main.py --dry-run
```

Tryb testowy wykorzystuje pliki JSON znajdujące się w:

`tests/fixtures/`

Dzięki temu możliwe jest sprawdzenie procesu generowania raportu bez wykonywania zapytań do API Zabbixa i Wazuha.

### 6.3. Sprawdzenie połączeń

W celu sprawdzenia dostępności systemów można uruchomić:

```bash
python live_check.py
```

Skrypt sprawdza połączenia z:
- Zabbix API.
- Wazuh Indexer.

### 6.4. Sprawdzenie poziomów alertów Wazuh

Skrypt diagnostyczny:

```bash
python wazuh_level_check.py
```

Wyświetla liczbę alertów w skonfigurowanym przedziale czasu oraz ich rozkład według poziomów ważności.

### 6.5. Test wysyłki wiadomości e-mail

Skrypt testowy:

```bash
python email_sender.py
```

Wykorzystuje protokół SMTP do próby wysłania testowej wiadomości.

**Aktualnie wysyłka wiadomości nie działa poprawnie. Szczegóły znajdują się w sekcji 8.**

---

## 7. Testy jednostkowe

Projekt wykorzystuje bibliotekę pytest.

Uruchomienie wszystkich testów:

```bash
pytest -v
```

Aktualne testy obejmują:

- Grupowanie powtarzających się alertów bezpieczeństwa.
- Rozdzielanie alertów pochodzących z różnych adresów IP.
- Obsługę brakujących danych w alertach.
- Rozpoznawanie nowych alertów.
- Rozpoznawanie wcześniej zapisanych alertów.
- Niezależne przechowywanie zdarzeń z różnych źródeł.

Testy korzystają z tymczasowych baz danych, dzięki czemu nie modyfikują właściwej historii raportów.

---

## 8. Aktualny stan projektu i znane problemy

Projekt znajduje się na etapie rozwoju i nie wszystkie zaplanowane funkcjonalności są jeszcze gotowe do wykorzystania operacyjnego.

### 8.1. Grupowanie alertów Wazuh

<font color="orange">Status: zaimplementowane, ale nieużywane w raporcie.</font>

W projekcie znajduje się moduł `security_groups.py`, który odpowiada za grupowanie powtarzających się alertów.

Grupowanie uwzględnia m.in.:
- Identyfikator reguły.
- Host, na którym wystąpiło zdarzenie.
- Adres IP lub konto użytkownika.
- Rodzaj operacji.

Mechanizm pozwala ograniczyć liczbę powtarzających się wpisów i przedstawić zbiorcze informacje o zdarzeniach.

Na obecnym etapie grupy alertów nie są jednak prezentowane w raporcie HTML.


### 8.2. Wysyłanie wiadomości e-mail

<font color="red">Status: niedziałające.</font>

W projekcie znajduje się moduł `email_sender.py`, który odpowiada za testowanie wysyłki wiadomości przez SMTP.

Aktualnie nie udało się nawiązać poprawnego połączenia ze skrzynką pocztową, mimo wprowadzenia prawidłowych danych uwierzytelniających do pliku `.env`.

Problem może być związany m.in. z:
- Konfiguracją SMTP po stronie dostawcy poczty.
- Wyłączonym uwierzytelnianiem SMTP AUTH.
- Polityką bezpieczeństwa Microsoft 365.
- Blokadą połączeń SMTP przez administratora lub zaporę sieciową.
- Wymaganiami dotyczącymi nowoczesnego uwierzytelniania OAuth 2.0.
- Ograniczeniami dotyczącymi logowania za pomocą loginu i hasła.

Samo posiadanie prawidłowego loginu i hasła nie gwarantuje możliwości uwierzytelnienia przez SMTP.

**Do wykonania:**
1. Zweryfikować konfigurację SMTP po stronie Microsoft 365.
2. Sprawdzić, czy SMTP AUTH jest dostępne dla używanej skrzynki.
3. Zweryfikować możliwość połączenia z serwerem SMTP na porcie 587.
4. Sprawdzić wymagania dotyczące uwierzytelniania.
5. Rozważyć wdrożenie OAuth 2.0 lub Microsoft Graph API.

Do czasu rozwiązania problemu raport należy generować i udostępniać ręcznie jako plik HTML.

### 8.3. Status funkcjonalności

| Funkcjonalność | Status |
|---|---|
| Integracja z Zabbix | Zaimplementowana |
| Integracja z Wazuh | Zaimplementowana |
| Filtrowanie problemów Zabbix | Zaimplementowane |
| Klasyfikacja alertów Wazuh | Zaimplementowana |
| Historia zdarzeń SQLite | Zaimplementowana |
| Generowanie raportu HTML | Zaimplementowane |
| Tryb testowy | Zaimplementowany |
| Testy jednostkowe | Częściowo zaimplementowane |
| Grupowanie alertów Wazuh | Zaimplementowane, nieprezentowane |
| Automatyczna wysyłka e-mail | Niedziałająca |

---

## 9. Planowany rozwój projektu

Planowane dalsze prace obejmują:

1. **Rozbudowa testów**
   - Testowanie integracji z API.
   - Testowanie filtrów bezpieczeństwa.
   - Testowanie generowania raportu.
   - Testowanie obsługi błędów połączeń.

2. **Uruchomienie wysyłki wiadomości e-mail**
   - Rozwiązanie problemu uwierzytelniania SMTP.
   - Integracja wysyłki z procesem generowania raportu.
   - Automatyczne przekazywanie raportu pracownikom.

3. **Automatyzacja generowania raportów**
   - Konfiguracja harmonogramu uruchamiania.
   - Automatyczne generowanie raportu o określonej porze.
   - Rejestrowanie błędów i wyników działania aplikacji.

---

## 10. Bezpieczeństwo i dobre praktyki

Podczas dalszego rozwoju projektu należy przestrzegać następujących zasad:

- Nie przechowywać haseł i tokenów bezpośrednio w kodzie źródłowym.
- Przechowywać dane dostępowe w pliku `.env`.
- Nie publikować pliku `.env` w repozytorium.
- Nie wyłączać weryfikacji certyfikatów TLS w środowisku produkcyjnym.
- Ograniczać uprawnienia kont wykorzystywanych do komunikacji z API.
- Rejestrować błędy komunikacji z systemami zewnętrznymi.
- Regularnie kontrolować poprawność pobieranych danych.
- Ograniczać dostęp do wygenerowanych raportów, ponieważ mogą zawierać informacje dotyczące bezpieczeństwa infrastruktury.

---

## 11. Podsumowanie

Aplikacja stanowi narzędzie wspierające dział IT w monitorowaniu infrastruktury oraz analizie zdarzeń bezpieczeństwa.

Łączy dane z Zabbixa i Wazuha, przetwarza je, zapisuje historię wykrytych zdarzeń i generuje czytelny raport HTML.

Główne mechanizmy pobierania danych, filtrowania, klasyfikacji oraz generowania raportów zostały zaimplementowane.

Do tego czasu aplikacja może być wykorzystywana do lokalnego generowania raportów i ich ręcznego udostępniania.

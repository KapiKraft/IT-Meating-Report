"""
Moduł main.py - główny moduł uruchomieniowy aplikacji IT Report.

Odpowiada za:
- Pobieranie danych z systemów Zabbix i Wazuh.
- Obsługę lokalnych danych testowych (tryb dry-run).
- Filtrowanie i przygotowywanie problemów z Zabbix.
- Klasyfikację i grupowanie alertów bezpieczeństwa z Wazuh.
- Aktualizację historii wykrytych problemów i alertów.
- Generowanie raportu HTML.
- Wyświetlanie podsumowania raportu w konsoli.

Moduł stanowi punkt wejściowy aplikacji.
"""

import argparse
import json
import logging
import re
import sys
from pathlib import Path

import requests

from app.config import load_settings
from app.filters import categorize_problem, get_duration, should_exclude
from app.report import render_report
from app.security_filters import classify_alert, get_alert_priority
from app.security_groups import group_security_alerts
from app.storage import update_history
from app.wazuh_client import WazuhClient
from app.zabbix_client import ZabbixClient


# ---------------------------------------------------------------------
# Konfiguracja ścieżek projektu
# ---------------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent.parent

ZABBIX_FIXTURE = (
    BASE_DIR / "tests" / "fixtures" / "zabbix_problems.json"
)

WAZUH_FIXTURE = (
    BASE_DIR / "tests" / "fixtures" / "wazuh_alerts.json"
)


# ---------------------------------------------------------------------
# Konfiguracja loggera
# ---------------------------------------------------------------------

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------
# Mapowanie poziomów ważności Zabbix
# ---------------------------------------------------------------------

SEVERITY_NAMES = {
    0: "Niesklasyfikowany",
    1: "Informacyjny",
    2: "Ostrzeżenie",
    3: "Średni",
    4: "Wysoki",
    5: "Krytyczny",
}


# ---------------------------------------------------------------------
# Obsługa lokalnych danych testowych
# ---------------------------------------------------------------------

def load_fixture(path: Path) -> dict:
    """
    Wczytuje dane testowe z pliku JSON.

    Args:
        path (Path): Ścieżka do pliku JSON.

    Returns:
        dict: Dane odczytane z pliku JSON.

    Raises:
        FileNotFoundError: Gdy wskazany plik nie istnieje.
        ValueError: Gdy plik zawiera nieprawidłowy format danych.
        json.JSONDecodeError: Gdy zawartość pliku nie jest poprawnym JSON.
    """

    if not path.exists():
        raise FileNotFoundError(
            f"Nie znaleziono pliku testowego: {path}"
        )

    with path.open("r", encoding="utf-8") as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError(
            f"Nieprawidłowy format pliku: {path}"
        )

    return data


# ---------------------------------------------------------------------
# Pobieranie danych z systemów monitorowania
# ---------------------------------------------------------------------

def get_live_data() -> tuple[list[dict], list[dict]]:
    """
    Pobiera aktualne dane z systemów Zabbix i Wazuh.

    Returns:
        tuple[list[dict], list[dict]]:
            - Lista aktywnych problemów z Zabbix.
            - Lista najnowszych alertów z Wazuh.
    """

    settings = load_settings()

    zabbix = ZabbixClient(settings)
    wazuh = WazuhClient(settings)

    # Nie generujemy raportu częściowego, jeśli któryś system nie odpowiada.
    problems = zabbix.get_active_problems()
    alerts = wazuh.get_recent_alerts()

    logger.info(
        "Zabbix zwrócił %d problemów.",
        len(problems),
    )

    logger.info(
        "Wazuh zwrócił %d alertów.",
        len(alerts),
    )

    return problems, alerts


# ---------------------------------------------------------------------
# Przygotowanie danych z Zabbix
# ---------------------------------------------------------------------

def prepare_zabbix(problems: list[dict]) -> list[dict]:
    """
    Filtruje, sortuje i aktualizuje historię problemów z Zabbix.

    Problemy wykluczone przez moduł filters.py są pomijane.
    Pozostałe sortowane są według ważności i czasu wystąpienia.

    Args:
        problems (list[dict]): Lista problemów pobranych z Zabbix.

    Returns:
        list[dict]: Przefiltrowana i posortowana lista problemów.
    """

    # Usunięcie problemów wykluczonych z raportu.
    filtered = [
        problem
        for problem in problems
        if not should_exclude(problem)
    ]

    # Sortowanie według ważności i czasu wystąpienia.
    filtered.sort(
        key=lambda problem: (
            -int(problem.get("severity", 0)),
            int(problem.get("clock", 0) or 0),
        )
    )

    # Aktualizacja historii problemów.
    return update_history("zabbix", filtered)


# ---------------------------------------------------------------------
# Przygotowanie opisów alertów Wazuh
# ---------------------------------------------------------------------

def describe_wazuh_alert(alert: dict) -> str:
    """
    Tworzy czytelny opis alertu bezpieczeństwa na podstawie
    szczegółów zdarzenia z Wazuh.

    Obsługiwane źródła zdarzeń:
    - Microsoft 365.
    - Windows.
    - Active Directory.
    - Pozostałe zdarzenia systemowe.

    Args:
        alert (dict): Słownik zawierający dane alertu Wazuh.

    Returns:
        str: Czytelny opis zdarzenia przeznaczony do raportu HTML.
    """

    # Pobranie podstawowych danych alertu.
    rule = alert.get("rule") or {}
    data = alert.get("data") or {}

    # -----------------------------------------------------------------
    # Obsługa zdarzeń Microsoft 365
    # -----------------------------------------------------------------

    office365 = data.get("office365") or {}

    if office365:
        operation = str(
            office365.get("Operation") or "nieznana operacja"
        )

        user = office365.get("UserId") or "Nieznany użytkownik"
        actor_entries = office365.get("Actor") or []

        # Wybór czytelnej nazwy aktora zamiast ServicePrincipal_GUID.
        actor_name = next(
            (
                str(item.get("ID"))
                for item in actor_entries
                if item.get("Type") == 1
                and item.get("ID")
                and not str(item.get("ID")).startswith(
                    "ServicePrincipal_"
                )
            ),
            None,
        )

        if actor_name:
            user = actor_name

        elif user.startswith("ServicePrincipal_"):
            user = (
                "Usługa/aplikacja ("
                + user.removeprefix("ServicePrincipal_")
                + ")"
            )

        targets = office365.get("Target") or []
        modified = office365.get("ModifiedProperties") or []

        # Rejestrowanie szczegółów zdarzeń Microsoft 365.
        logger.info(
            "DEBUG M365 ACTOR: %s",
            {
                "UserId": office365.get("UserId"),
                "UserType": office365.get("UserType"),
                "Actor": office365.get("Actor"),
                "Target": targets,
                "ObjectId": office365.get("ObjectId"),
            },
        )

        result = str(
            office365.get("ResultStatus") or ""
        )

        # Wyszukanie czytelnej nazwy obiektu docelowego.
        target_name = next(
            (
                str(item.get("ID"))
                for item in targets
                if item.get("Type") == 1 and item.get("ID")
            ),
            None,
        )

        # Obsługa udzielania zgód aplikacjom Microsoft 365.
        if operation.lower().rstrip(".") == "consent to application":
            admin_consent = next(
                (
                    item.get("NewValue")
                    for item in modified
                    if item.get("Name") == "ConsentContext.IsAdminConsent"
                ),
                None,
            )

            permissions = next(
                (
                    str(item.get("NewValue") or "")
                    for item in modified
                    if item.get("Name") == "ConsentAction.Permissions"
                ),
                "",
            )

            # Wyodrębnienie zakresów uprawnień.
            scope_match = re.search(
                r"Scope:\s*([^\],]+)",
                permissions,
            )

            scopes = (
                scope_match.group(1).strip()
                if scope_match
                else ""
            )

            consent_type = (
                "udzielił zgody administratora na aplikację"
                if str(admin_consent).lower() == "true"
                else "udzielił zgody na aplikację"
            )

            app_name = (
                target_name
                or office365.get("ObjectId")
                or "o nieustalonej nazwie"
            )

            description = (
                f"{user} {consent_type} „{app_name}”"
            )

            if scopes:
                description += f"; zakres uprawnień: {scopes}"

            if result:
                description += f"; wynik: {result}"

            return description

        # Obsługa pozostałych operacji Microsoft 365.
        description = (
            f"{user} — operacja M365: {operation}"
        )

        if target_name:
            description += f"; obiekt: {target_name}"

        elif office365.get("ObjectId"):
            description += (
                f"; ObjectId: {office365['ObjectId']}"
            )

        if result:
            description += f"; wynik: {result}"

        return description

    # -----------------------------------------------------------------
    # Obsługa zdarzeń Windows i Active Directory
    # -----------------------------------------------------------------

    win = data.get("win") or {}
    eventdata = win.get("eventdata") or {}
    system = win.get("system") or {}

    event_id = str(system.get("eventID") or "")

    actor = eventdata.get("subjectUserName")
    actor_domain = eventdata.get("subjectDomainName")

    target = eventdata.get("targetUserName")
    target_domain = eventdata.get("targetDomainName")

    # Budowanie pełnej nazwy użytkownika wykonującego operację.
    actor_name = (
        f"{actor_domain}\\{actor}"
        if actor and actor_domain
        else actor
    )

    # Budowanie pełnej nazwy konta docelowego.
    target_name = (
        f"{target_domain}\\{target}"
        if target and target_domain
        else target
    )

    member = (
        eventdata.get("memberName")
        or eventdata.get("memberSid")
    )

    group = (
        eventdata.get("targetUserName")
        or eventdata.get("groupName")
    )

    # Typowe zdarzenia dotyczące kont użytkowników.
    account_events = {
        "4720": "utworzył konto",
        "4722": "włączył konto",
        "4724": "zainicjował reset hasła konta",
        "4725": "wyłączył konto",
        "4726": "usunął konto",
        "4738": "zmienił właściwości konta",
        "4740": "zablokował konto",
        "4767": "odblokował konto",
        "4781": "zmienił nazwę konta",
    }

    if event_id in account_events and actor_name and target_name:
        return (
            f"{actor_name} {account_events[event_id]} "
            f"{target_name} (zdarzenie {event_id})"
        )

    # Zdarzenia związane z członkostwem w grupach.
    group_events = {
        "4728": "dodał członka do grupy",
        "4729": "usunął członka z grupy",
        "4732": "dodał członka do grupy",
        "4733": "usunął członka z grupy",
        "4756": "dodał członka do grupy",
        "4757": "usunął członka z grupy",
    }

    if event_id in group_events and actor_name:
        if member and group:
            return (
                f"{actor_name} {group_events[event_id]} "
                f"{group}: {member} (zdarzenie {event_id})"
            )

        if target_name:
            return (
                f"{actor_name} {group_events[event_id]} "
                f"{target_name} (zdarzenie {event_id})"
            )

    # Obsługa zmiany hasła przez użytkownika.
    if event_id == "4723" and actor_name:
        return (
            f"{actor_name} próbował zmienić hasło"
            + (
                f" konta {target_name}"
                if target_name
                else ""
            )
            + f" (zdarzenie {event_id})"
        )

    # Wykorzystanie rzeczywistego komunikatu systemowego Windows.
    if system.get("message"):
        message = str(system["message"]).strip()

        first_line = next(
            (
                line.strip()
                for line in message.splitlines()
                if line.strip()
            ),
            "",
        )

        if first_line:
            description = first_line.strip('" ')

            if (
                actor_name
                and actor_name.lower() not in description.lower()
            ):
                description += f"; wykonawca: {actor_name}"

            if (
                target_name
                and target_name.lower() not in description.lower()
            ):
                description += f"; konto docelowe: {target_name}"

            if event_id:
                description += (
                    f" (zdarzenie Windows {event_id})"
                )

            return description

    # Ogólny opis zdarzeń Windows.
    if event_id:
        details = []

        if actor_name:
            details.append(f"wykonawca: {actor_name}")

        if target_name:
            details.append(f"obiekt: {target_name}")

        description = f"Zdarzenie Windows {event_id}"

        if details:
            description += "; " + "; ".join(details)

        return description

    # Domyślny opis pozostałych typów alertów.
    description = (
        alert.get("full_log")
        or rule.get("description")
        or "Brak szczegółów zdarzenia"
    )

    return str(description)

# ---------------------------------------------------------------------
# Przygotowanie i klasyfikacja alertów Wazuh
# ---------------------------------------------------------------------

def prepare_wazuh(
    alerts: list[dict],
) -> tuple[list[dict], list[tuple[dict, str]]]:
    """
    Filtruje, klasyfikuje i przygotowuje alerty Wazuh do raportu.

    Proces obejmuje:
    - Normalizację struktury pobranych alertów.
    - Pomijanie wybranych zdarzeń dotyczących zmiany własnego hasła.
    - Klasyfikację alertów bezpieczeństwa.
    - Sortowanie według priorytetu.
    - Aktualizację historii alertów.
    - Przygotowanie danych do raportu HTML.

    Args:
        alerts (list[dict]): Lista alertów pobranych z Wazuh.

    Returns:
        tuple[list[dict], list[tuple[dict, str]]]:
            - Lista alertów przygotowanych do raportu.
            - Lista ważnych alertów wraz z przypisanymi kategoriami.
    """

    important = []

    # Wstępna filtracja i klasyfikacja alertów.
    for item in alerts:

        # Dane z API znajdują się bezpośrednio w _source.
        # Fixture może zawierać dane w strukturze hits/hits.
        alert = item.get("_source", item)

        data = alert.get("data") or {}
        win = data.get("win") or {}
        system = win.get("system") or {}
        eventdata = win.get("eventdata") or {}

        event_id = str(system.get("eventID") or "")

        actor = eventdata.get("subjectUserName")
        target = eventdata.get("targetUserName")

        # Pominięcie zdarzeń 4723, w których użytkownik próbuje
        # zmienić własne hasło.
        if (
            event_id == "4723"
            and actor
            and target
            and actor.casefold() == target.casefold()
        ):
            continue

        # Przypisanie kategorii na podstawie danych alertu.
        category = classify_alert(alert)

        if category is not None:
            important.append((alert, category))

    # Sortowanie alertów według priorytetu.
    important.sort(
        key=lambda item: get_alert_priority(item[0]),
        reverse=True,
    )

    # Aktualizacja historii alertów Wazuh.
    history_items = update_history(
        "wazuh",
        [
            {
                **alert,
                "_history_category": category,
            }
            for alert, category in important
        ],
    )

    # Przygotowanie danych do raportu HTML.
    report_items = []

    for alert in history_items:
        category = alert.get(
            "_history_category",
            "Pozostałe alerty",
        )

        agent = alert.get("agent") or {}
        rule = alert.get("rule") or {}

        # Rejestrowanie szczegółów alertów Microsoft 365.
        if (
            "m365" in str(category).lower()
            or "office" in str(category).lower()
        ):
            logger.info(
                "DEBUG M365: rule_id=%s, data=%s",
                rule.get("id"),
                alert.get("data", {}),
            )

        report_items.append({
            "category": category,
            "host": (
                agent.get("name")
                or agent.get("host")
                or "Nieznany host"
            ),
            "description": describe_wazuh_alert(alert),
            "level": get_alert_priority(alert),
            "timestamp": alert.get("@timestamp", "Nieznany"),
            "is_new": alert.get("is_new", False),
            "first_seen": alert.get("first_seen", "Nieznany"),
            "duration_seconds": alert.get("duration_seconds", 0),
        })

    # Przygotowanie alertów do dalszego grupowania.
    important_alerts = [
        (
            alert,
            alert.get(
                "_history_category",
                "Pozostałe alerty",
            ),
        )
        for alert in history_items
    ]

    return report_items, important_alerts


# ---------------------------------------------------------------------
# Główna funkcja aplikacji
# ---------------------------------------------------------------------

def main() -> int:
    """
    Uruchamia główny proces generowania raportu IT.

    Obsługuje dwa tryby działania:

    LIVE:
        Pobiera aktualne dane z systemów Zabbix i Wazuh.

    DRY-RUN:
        Wykorzystuje lokalne pliki JSON bez komunikacji z API.

    Returns:
        int:
            0 - raport został wygenerowany poprawnie.
            1 - wystąpił błąd podczas generowania raportu.
    """

    # Konfiguracja argumentów uruchomieniowych.
    parser = argparse.ArgumentParser(
        description="Raport IT"
    )

    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Użyj lokalnych danych testowych zamiast API",
    )

    args = parser.parse_args()

    # Konfiguracja logowania.
    logging.basicConfig(
        level=logging.INFO,
        format="%(levelname)s: %(message)s",
    )

    try:
        # -------------------------------------------------------------
        # Pobieranie danych testowych lub produkcyjnych
        # -------------------------------------------------------------

        if args.dry_run:
            print(
                "TRYB TESTOWY — używam lokalnych danych, bez API."
            )

            zabbix_data = load_fixture(ZABBIX_FIXTURE)
            wazuh_data = load_fixture(WAZUH_FIXTURE)

            problems = zabbix_data.get("result", [])

            hits = (
                wazuh_data.get("hits", {})
                .get("hits", [])
            )

            # Odtworzenie struktury alertów wykorzystywanej przez API.
            alerts = [
                {
                    "_id": hit.get("_id"),
                    "_index": hit.get("_index"),
                    **hit.get("_source", {}),
                }
                for hit in hits
            ]

        else:
            print(
                "TRYB LIVE — pobieram dane z Zabbixa i Wazuha."
            )

            problems, alerts = get_live_data()

        # -------------------------------------------------------------
        # Przetwarzanie danych Zabbix i Wazuh
        # -------------------------------------------------------------

        filtered_problems = prepare_zabbix(problems)

        wazuh_report_items, important_alerts = prepare_wazuh(
            alerts
        )

        # Grupowanie alertów bezpieczeństwa.
        wazuh_groups = group_security_alerts(
            [
                alert
                for alert, _category in important_alerts
            ]
        )

        # -------------------------------------------------------------
        # Generowanie raportu HTML
        # -------------------------------------------------------------

        report_path = render_report(
            zabbix_problems=filtered_problems,
            wazuh_alerts=wazuh_report_items,
            wazuh_groups=wazuh_groups,
        )

        # -------------------------------------------------------------
        # Podsumowanie raportu
        # -------------------------------------------------------------

        print("\n=== PODSUMOWANIE RAPORTU IT ===")

        print(f"Zabbix — pobrane problemy: {len(problems)}")

        print(
            f"Zabbix — po wykluczeniach: {len(filtered_problems)}"
        )

        print(f"Wazuh — pobrane alerty: {len(alerts)}")

        print(
            f"Wazuh — istotne alerty: {len(important_alerts)}"
        )

        print(f"\nRaport HTML zapisany w: {report_path}")

        # -------------------------------------------------------------
        # Wyświetlenie najważniejszych problemów Zabbix
        # -------------------------------------------------------------

        print("\n=== NAJWAŻNIEJSZE PROBLEMY ZABBIX ===")

        for problem in filtered_problems[:10]:
            hosts = problem.get("hosts") or []

            host = (
                hosts[0].get("name", "Nieznany host")
                if hosts
                else "Nieznany host"
            )

            severity = int(
                problem.get("severity", 0) or 0
            )

            print(
                f"Kategoria: {categorize_problem(problem)}"
            )

            print(f"Host: {host}")

            print(
                f"Problem: {problem.get('name', 'Brak opisu')}"
            )

            print(
                f"Ważność: "
                f"{SEVERITY_NAMES.get(severity, 'Nieznana')}"
            )

            print(
                f"Od: {get_duration(problem.get('clock', ''))}"
            )

            print("-" * 50)

        # -------------------------------------------------------------
        # Wyświetlenie najważniejszych alertów Wazuh
        # -------------------------------------------------------------

        print("\n=== NAJWAŻNIEJSZE ALERTY WAZUH ===")

        for alert, category in important_alerts[:10]:
            rule = alert.get("rule") or {}
            agent = alert.get("agent") or {}

            print(f"Kategoria: {category}")

            print(
                "Host: "
                f"{agent.get('name') or agent.get('host', 'Nieznany host')}"
            )

            print(
                f"Zdarzenie: {rule.get('description', 'Brak opisu')}"
            )

            print(
                f"Poziom Wazuh: {get_alert_priority(alert)}"
            )

            print(
                f"Czas: {alert.get('@timestamp', 'Nieznany')}"
            )

            print("-" * 50)

        return 0

    # -------------------------------------------------------------
    # Obsługa błędów aplikacji
    # -------------------------------------------------------------

    except (
        ValueError,
        OSError,
        requests.RequestException,
        RuntimeError,
    ) as exc:
        logger.error(
            "Nie udało się wygenerować raportu: %s",
            exc,
        )

        return 1


# ---------------------------------------------------------------------
# Punkt wejściowy aplikacji
# ---------------------------------------------------------------------

if __name__ == "__main__":
    sys.exit(main())
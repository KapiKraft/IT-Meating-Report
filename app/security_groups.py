"""
Moduł security_groups.py - grupowanie alertów bezpieczeństwa.

Odpowiada za:
- Grupowanie alertów Wazuh według identyfikatora reguły.
- Łączenie zdarzeń pochodzących z tego samego hosta.
- Identyfikowanie użytkowników, adresów IP i operacji.
- Zliczanie wystąpień poszczególnych alertów.
- Określanie czasu pierwszego i ostatniego wystąpienia zdarzenia.
- Sortowanie grup alertów według liczby wystąpień.

Moduł współpracuje z security_filters.py, wykorzystując
funkcję classify_alert() do określania kategorii zdarzeń.
"""

from collections import defaultdict
from datetime import datetime, timezone

from app.security_filters import classify_alert


# ---------------------------------------------------------------------
# Pomocnicze funkcje przetwarzania danych
# ---------------------------------------------------------------------

def _value(data: dict, *keys: str) -> str:
    """
    Zwraca pierwszą dostępną i niepustą wartość z podanych pól.

    Obsługuje również zagnieżdżone struktury słowników,
    wykorzystując zapis z kropkami, np. source.ip.

    Args:
        data (dict): Słownik zawierający dane alertu.
        *keys (str): Nazwy pól, z których mają być pobrane wartości.

    Returns:
        str: Pierwsza znaleziona wartość lub "Nieznane",
        jeśli żadne z pól nie zawiera danych.
    """

    for key in keys:
        current = data

        # Obsługa pól zagnieżdżonych, np. source.ip.
        for part in key.split("."):
            if not isinstance(current, dict):
                current = None
                break

            current = current.get(part)

        if current is not None and str(current).strip():
            return str(current)

    return "Nieznane"


def _timestamp(alert: dict) -> datetime | None:
    """
    Odczytuje i normalizuje znacznik czasu alertu.

    Obsługiwany jest format ISO 8601, w tym znaczniki czasu
    zakończone literą Z oznaczającą strefę UTC.

    Jeśli znacznik czasu nie zawiera informacji o strefie,
    przyjmowana jest strefa UTC.

    Args:
        alert (dict): Słownik zawierający dane alertu Wazuh.

    Returns:
        datetime | None:
            Data i czas w strefie UTC lub None,
            jeśli znacznik czasu jest nieprawidłowy.
    """

    raw = alert.get("@timestamp")

    if not raw:
        return None

    try:
        # Konwersja formatu ISO 8601 do obiektu datetime.
        value = datetime.fromisoformat(
            str(raw).replace("Z", "+00:00")
        )

        # Jeśli brakuje informacji o strefie czasowej,
        # traktujemy otrzymaną wartość jako czas UTC.
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)

        return value.astimezone(timezone.utc)

    except (ValueError, TypeError):
        return None


# ---------------------------------------------------------------------
# Grupowanie alertów bezpieczeństwa
# ---------------------------------------------------------------------

def group_security_alerts(alerts: list[dict]) -> list[dict]:
    """
    Grupuje alerty bezpieczeństwa według wspólnych parametrów.

    Alerty łączone są na podstawie:
    - Identyfikatora reguły Wazuh.
    - Nazwy hosta, na którym wystąpiło zdarzenie.
    - Adresu IP lub identyfikatora użytkownika.
    - Operacji, w przypadku wybranych reguł VPN.

    Liczba wystąpień jest obliczana na podstawie rzeczywistej
    liczby dokumentów alertów, a nie pola rule.firedtimes.

    Dla każdej grupy określane są:
    - Identyfikator reguły.
    - Klasyfikacja zdarzenia.
    - Kategoria alertu.
    - Host.
    - Użytkownik lub adres IP.
    - Liczba wystąpień.
    - Czas pierwszego wystąpienia.
    - Czas ostatniego wystąpienia.

    Args:
        alerts (list[dict]): Lista alertów pobranych z Wazuh.

    Returns:
        list[dict]: Posortowana lista pogrupowanych alertów.
    """

    groups = defaultdict(list)

    # -----------------------------------------------------------------
    # Przygotowanie i przypisanie alertów do grup
    # -----------------------------------------------------------------

    for item in alerts:
        # Obsługa danych bezpośrednio z API oraz danych testowych.
        alert = item.get("_source", item)

        rule = alert.get("rule") or {}
        agent = alert.get("agent") or {}
        data = alert.get("data") or {}

        rule_id = str(rule.get("id", ""))

        # -------------------------------------------------------------
        # Identyfikacja użytkownika lub adresu IP
        # -------------------------------------------------------------

        # Reguły dotyczące połączeń VPN i ruchu WWW
        # grupowane są według źródłowego adresu IP.
        if rule_id in {"100200", "100212", "100250"}:
            identity = _value(
                data,
                "srcip",
                "src_ip",
                "source.ip",
            )

        # Reguły dotyczące kont użytkowników i blokad
        # grupowane są według nazwy konta.
        elif rule_id in {"100201", "100211", "100232", "100233"}:
            identity = _value(
                data,
                "dstuser",
                "user",
                "username",
                "targetUserName",
            )

        # Pozostałe reguły korzystają z ogólnego zestawu pól.
        else:
            identity = _value(
                data,
                "user",
                "username",
                "dstuser",
                "srcip",
                "src_ip",
            )

        # Pobranie nazwy operacji, jeśli występuje w alercie.
        operation = _value(data, "operation")

        # Utworzenie klucza identyfikującego grupę alertów.
        # W przypadku reguły 100200 uwzględniana jest również operacja.
        key = (
            rule_id,
            _value(agent, "name", "host"),
            identity,
            operation if rule_id == "100200" else "",
        )

        groups[key].append(alert)

    # -----------------------------------------------------------------
    # Przygotowanie wynikowych grup alertów
    # -----------------------------------------------------------------

    result = []

    for (rule_id, host, identity, operation), items in groups.items():

        # Pobranie poprawnych znaczników czasu ze wszystkich alertów.
        times = [
            parsed
            for item in items
            if (parsed := _timestamp(item)) is not None
        ]

        # Sortowanie chronologiczne w celu ustalenia
        # pierwszego i ostatniego wystąpienia zdarzenia.
        times.sort()

        rule = items[0].get("rule") or {}

        # Klasyfikacja grupy na podstawie pierwszego alertu.
        classification = classify_alert(items[0])

        # Przygotowanie nazwy kategorii do prezentacji.
        category = (
            classification
            or rule.get(
                "classification",
                "Alert bezpieczeństwa",
            )
        )

        # Jeśli klasyfikacja zawiera pełną nazwę kategorii,
        # np. "VPN — błędne logowania z jednego IP",
        # pozostawiana jest jej pierwsza część.
        if isinstance(category, str):
            category = category.split(" — ")[0]

        result.append({
            "rule_id": rule_id or "Nieznane",
            "classification": classification,
            "category": category,
            "host": host,
            "identity": identity,
            "count": len(items),
            "first_seen": (
                times[0].astimezone().strftime(
                    "%Y-%m-%d %H:%M:%S"
                )
                if times
                else "Nieznany"
            ),
            "last_seen": (
                times[-1].astimezone().strftime(
                    "%Y-%m-%d %H:%M:%S"
                )
                if times
                else "Nieznany"
            ),
        })

    # -----------------------------------------------------------------
    # Sortowanie grup według liczby wystąpień
    # -----------------------------------------------------------------

    # Grupy z największą liczbą zdarzeń prezentowane są jako pierwsze.
    # Przy jednakowej liczbie wystąpień uwzględniany jest czas ostatniego
    # wystąpienia alertu.
    result.sort(
        key=lambda group: (
            group["count"],
            group["last_seen"],
        ),
        reverse=True,
    )

    return result
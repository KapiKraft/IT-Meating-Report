
"""
Moduł filters.py - filtrowanie i kategoryzacja alertów IT.

Odpowiada za:
- Wykluczanie problemów dotyczących określonych systemów.
- Automatyczne przypisywanie alertów do odpowiednich kategorii.
- Obliczanie czasu trwania aktywnych problemów.

Moduł wykorzystywany podczas przetwarzania alertów
pochodzących z systemu monitorowania infrastruktury IT.
"""

from datetime import datetime, timezone


# ---------------------------------------------------------------------
# Konfiguracja filtrowania alertów
# ---------------------------------------------------------------------

# Nazwy systemów i frazy, których wystąpienie powoduje wykluczenie
# danego problemu z raportu.
EXCLUDED_TERMS = (
    "freepbx",
    "iscsi",
    "recording",
    "recordings",
    "nagrania",
    "asterisk",
)


# ---------------------------------------------------------------------
# Konfiguracja kategorii alertów
# ---------------------------------------------------------------------

# Słowa kluczowe przypisane do poszczególnych kategorii.
# Kategoryzacja odbywa się na podstawie nazwy problemu oraz danych hosta.
CATEGORY_KEYWORDS = {
    "Dyski i storage": (
        "disk",
        "storage",
        "filesystem",
        "file system",
        "space usage",
        "clusterstorage",
        "volume",
    ),
    "Backupy": (
        "backup",
        "back-up",
        "snapshot",
        "kopi",
    ),
    "Sieć": (
        "network",
        "interface",
        "packet loss",
        "latency",
        "ping",
        "connectivity",
    ),
    "Usługi": (
        "service",
        "process",
        "application",
        "http",
        "database",
        "sql",
    ),
    "Agenty i monitoring": (
        "zabbix agent",
        "agent is unavailable",
        "wazuh agent",
        "monitoring",
    ),
}


# ---------------------------------------------------------------------
# Filtrowanie problemów
# ---------------------------------------------------------------------

def should_exclude(problem: dict) -> bool:
    """
    Sprawdza, czy problem powinien zostać wykluczony z raportu.

    Analizowane są:
    - Nazwa problemu.
    - Nazwy hostów.
    - Nazwy widoczne hostów.

    Porównanie odbywa się bez rozróżniania wielkości liter.

    Args:
        problem (dict): Słownik zawierający dane problemu.

    Returns:
        bool: True, jeśli problem zawiera wykluczoną frazę,
            False w przeciwnym przypadku.
    """

    hosts = problem.get("hosts", [])

    # Przygotowanie tekstu do analizy.
    text_parts = [str(problem.get("name", ""))]

    for host in hosts:
        text_parts.append(str(host.get("host", "")))
        text_parts.append(str(host.get("name", "")))

    # Połączenie wszystkich danych i ujednolicenie wielkości liter.
    searchable_text = " ".join(text_parts).casefold()

    # Sprawdzenie występowania wykluczonych fraz.
    return any(
        term in searchable_text
        for term in EXCLUDED_TERMS
    )


# ---------------------------------------------------------------------
# Kategoryzacja problemów
# ---------------------------------------------------------------------

def categorize_problem(problem: dict) -> str:
    """
    Przypisuje problem do odpowiedniej kategorii.

    Kategoria ustalana jest na podstawie słów kluczowych
    występujących w nazwie problemu lub danych hosta.

    Kategorie są sprawdzane zgodnie z kolejnością zdefiniowaną
    w słowniku CATEGORY_KEYWORDS.

    Args:
        problem (dict): Słownik zawierający dane problemu.

    Returns:
        str: Nazwa przypisanej kategorii lub "Inne",
            jeśli nie znaleziono pasujących słów kluczowych.
    """

    hosts = problem.get("hosts", [])

    # Przygotowanie danych problemu i hostów do analizy.
    text_parts = [str(problem.get("name", ""))]

    for host in hosts:
        text_parts.append(str(host.get("host", "")))
        text_parts.append(str(host.get("name", "")))

    searchable_text = " ".join(text_parts).casefold()

    # Wyszukiwanie słów kluczowych w kolejnych kategoriach.
    for category, keywords in CATEGORY_KEYWORDS.items():
        if any(
            keyword in searchable_text
            for keyword in keywords
        ):
            return category

    # Kategoria domyślna dla nierozpoznanych problemów.
    return "Inne"


# ---------------------------------------------------------------------
# Obliczanie czasu trwania problemów
# ---------------------------------------------------------------------

def get_duration(clock: str) -> str:
    """
    Oblicza czas, jaki upłynął od rozpoczęcia problemu.

    Wartość wejściowa powinna zawierać znacznik czasu Unix.
    Obliczenia wykonywane są względem aktualnego czasu UTC.

    Args:
        clock (str): Znacznik czasu Unix określający moment
            rozpoczęcia problemu.

    Returns:
        str: Czas trwania w czytelnym formacie:
            - Dni i godziny.
            - Godziny i minuty.
            - Minuty.

        W przypadku nieprawidłowych danych zwracana jest
        wartość "Nieznany".
    """

    try:
        # Konwersja znacznika czasu Unix na datę UTC.
        started = datetime.fromtimestamp(
            int(clock),
            tz=timezone.utc,
        )

        # Pobranie aktualnego czasu UTC.
        now = datetime.now(timezone.utc)

        # Obliczenie różnicy czasu w sekundach.
        # Wartość ujemna jest ograniczana do zera.
        seconds = max(
            0,
            int((now - started).total_seconds()),
        )

        # Konwersja sekund na dni, godziny i minuty.
        days, remainder = divmod(seconds, 86400)
        hours, remainder = divmod(remainder, 3600)
        minutes = remainder // 60

        # Przygotowanie czytelnego formatu czasu.
        if days:
            return f"{days} d, {hours} godz."

        if hours:
            return f"{hours} godz., {minutes} min."

        return f"{minutes} min."

    except (TypeError, ValueError, OSError, OverflowError):
        # Obsługa nieprawidłowych lub niemożliwych do przetworzenia
        # znaczników czasu.
        return "Nieznany"

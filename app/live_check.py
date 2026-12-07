"""
Moduł live_check.py - diagnostyka połączeń z systemami monitoringu.

Odpowiada za:
- Wczytywanie konfiguracji połączeń z pliku .env.
- Inicjalizację klientów komunikacyjnych Zabbix i Wazuh.
- Weryfikację dostępności Zabbix API.
- Weryfikację dostępności Wazuh Indexer / OpenSearch.
- Pobieranie aktywnych problemów z Zabbixa.
- Pobieranie alertów bezpieczeństwa z Wazuha.
- Rejestrowanie wyników przeprowadzonych testów.
- Obsługę błędów konfiguracji i komunikacji z systemami zewnętrznymi.

Moduł służy do niezależnego sprawdzania poprawności komunikacji
aplikacji raportującej IT z systemami monitoringu.

Wszystkie operacje wykonywane są wyłącznie w trybie odczytu.
Moduł nie wprowadza żadnych zmian w monitorowanych systemach.
"""

import logging
import sys

import requests

from app.config import load_settings
from app.zabbix_client import ZabbixClient
from app.wazuh_client import WazuhClient


# ---------------------------------------------------------------------
# Konfiguracja systemu logowania
# ---------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(levelname)s: %(message)s",
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------
# Główna procedura diagnostyczna
# ---------------------------------------------------------------------

def main() -> int:
    """
    Przeprowadza testy komunikacji z Zabbix API i Wazuh Indexer.

    Procedura obejmuje:
    1. Wczytanie konfiguracji aplikacji.
    2. Utworzenie klientów komunikacyjnych.
    3. Sprawdzenie połączenia z Zabbix API.
    4. Sprawdzenie połączenia z Wazuh Indexer.
    5. Pobranie danych testowych z obu systemów.
    6. Zapisanie wyników diagnostyki w logach.

    Testy poszczególnych systemów wykonywane są niezależnie.
    Błąd komunikacji z jednym systemem nie przerywa testowania
    drugiego systemu.

    Returns:
        int:
            0 - wszystkie testy zakończyły się powodzeniem.
            1 - wystąpił błąd konfiguracji lub komunikacji.
    """

    # -------------------------------------------------------------
    # Inicjalizacja konfiguracji i klientów API
    # -------------------------------------------------------------

    try:
        settings = load_settings()

        zabbix = ZabbixClient(settings)
        wazuh = WazuhClient(settings)

    except (ValueError, OSError) as exc:
        logger.error(
            "Błąd konfiguracji aplikacji: %s",
            exc,
        )
        return 1

    # Liczba systemów, z którymi nie udało się nawiązać komunikacji.
    errors = 0

    # -------------------------------------------------------------
    # Weryfikacja połączenia z Zabbix API
    # -------------------------------------------------------------

    try:
        # Pobranie aktualnie aktywnych problemów monitorowanych
        # przez system Zabbix.
        problems = zabbix.get_active_problems()

        print(
            f"Zabbix: połączenie działa; "
            f"pobrano {len(problems)} problemów."
        )

    except (
        requests.RequestException,
        RuntimeError,
        ValueError,
    ) as exc:
        logger.error(
            "Nie udało się pobrać danych z Zabbixa: %s",
            exc,
        )
        errors += 1

    # -------------------------------------------------------------
    # Weryfikacja połączenia z Wazuh Indexer / OpenSearch
    # -------------------------------------------------------------

    try:
        # Pobranie alertów bezpieczeństwa z indeksów Wazuha.
        alerts = wazuh.get_recent_alerts()

        print(
            f"Wazuh: połączenie działa; "
            f"pobrano {len(alerts)} alertów."
        )

    except (
        requests.RequestException,
        RuntimeError,
        ValueError,
    ) as exc:
        logger.error(
            "Nie udało się pobrać alertów Wazuha: %s",
            exc,
        )
        errors += 1

    # -------------------------------------------------------------
    # Podsumowanie wyników diagnostyki
    # -------------------------------------------------------------

    if errors:
        logger.warning(
            "Diagnostyka zakończona z błędami. "
            "Liczba systemów z problemami komunikacyjnymi: %d.",
            errors,
        )
        return 1

    logger.info(
        "Połączenie ze wszystkimi systemami monitoringu "
        "działa poprawnie."
    )

    return 0


# ---------------------------------------------------------------------
# Punkt wejścia programu
# ---------------------------------------------------------------------

if __name__ == "__main__":
    sys.exit(main())
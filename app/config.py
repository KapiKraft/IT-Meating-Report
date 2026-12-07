
"""
Moduł konfiguracji aplikacji.

Odpowiada za:
- Wczytywanie zmiennych środowiskowych z pliku .env.
- Przechowywanie konfiguracji połączeń z Zabbix i Wazuh.
- Walidację wymaganych parametrów konfiguracyjnych.
- Kontrolę poprawności wybranych wartości konfiguracyjnych.
"""

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


# ---------------------------------------------------------------------
# Konfiguracja ścieżek i zmiennych środowiskowych
# ---------------------------------------------------------------------

# Katalog główny projektu.
BASE_DIR = Path(__file__).resolve().parent.parent

# Wczytanie zmiennych środowiskowych z pliku .env.
load_dotenv(BASE_DIR / ".env")


# ---------------------------------------------------------------------
# Struktura konfiguracji aplikacji
# ---------------------------------------------------------------------

@dataclass(frozen=True)
class Settings:
    """
    Przechowuje konfigurację aplikacji.

    Klasa jest niemodyfikowalna (frozen=True), dzięki czemu wartości
    konfiguracyjne nie mogą zostać zmienione po utworzeniu obiektu.
    """

    # Konfiguracja połączenia z API Zabbix.
    zabbix_url: str
    zabbix_user: str
    zabbix_password: str
    zabbix_api_token: str
    zabbix_token_name: str

    # Konfiguracja połączenia z Wazuh Indexer.
    wazuh_url: str
    wazuh_user: str
    wazuh_password: str
    wazuh_index_patterns: list[str]
    wazuh_verify_tls: bool
    wazuh_ca_bundle: str

    # Parametry generowania raportów.
    report_lookback_hours: int


# ---------------------------------------------------------------------
# Ładowanie i walidacja konfiguracji
# ---------------------------------------------------------------------

def load_settings() -> Settings:
    """
    Wczytuje i waliduje konfigurację aplikacji ze zmiennych środowiskowych.

    Sprawdza poprawność parametrów TLS, zakresu czasowego raportu
    oraz obecność wymaganych danych dostępowych do usług Zabbix
    i Wazuh Indexer.

    Returns:
        Settings: Obiekt zawierający kompletną konfigurację aplikacji.

    Raises:
        ValueError: Gdy brakuje wymaganych zmiennych środowiskowych
            lub gdy podane wartości są nieprawidłowe.
    """

    # Walidacja ustawienia weryfikacji certyfikatu TLS.
    verify_raw = os.getenv("WAZUH_VERIFY_TLS", "true").strip().lower()

    if verify_raw not in ("true", "false"):
        raise ValueError(
            "WAZUH_VERIFY_TLS musi mieć wartość true lub false."
        )

    # Pobranie i walidacja zakresu godzin uwzględnianych w raporcie.
    try:
        lookback = int(os.getenv("REPORT_LOOKBACK_HOURS", "24"))
    except ValueError:
        raise ValueError(
            "REPORT_LOOKBACK_HOURS musi być liczbą całkowitą."
        ) from None

    if lookback < 1:
        raise ValueError(
            "REPORT_LOOKBACK_HOURS musi wynosić co najmniej 1."
        )

    # Pobranie wzorców indeksów Wazuh.
    # Obsługiwanych jest wiele wzorców oddzielonych przecinkami.
    patterns = [
        item.strip()
        for item in os.getenv(
            "WAZUH_INDEX_PATTERNS",
            "wazuh-alerts-*"
        ).split(",")
        if item.strip()
    ]

    # Utworzenie obiektu zawierającego konfigurację aplikacji.
    settings = Settings(
        # Zabbix.
        zabbix_url=os.getenv("ZABBIX_URL", "").strip(),
        zabbix_user=os.getenv("ZABBIX_USER", "").strip(),
        zabbix_password=os.getenv("ZABBIX_PASSWORD", ""),
        zabbix_api_token=os.getenv("ZABBIX_API_TOKEN", "").strip(),
        zabbix_token_name=os.getenv("ZABBIX_TOKEN_NAME", "").strip(),

        # Wazuh Indexer.
        wazuh_url=os.getenv(
            "WAZUH_INDEXER_URL", ""
        ).strip().rstrip("/"),
        wazuh_user=os.getenv("WAZUH_INDEXER_USER", "").strip(),
        wazuh_password=os.getenv("WAZUH_INDEXER_PASSWORD", ""),
        wazuh_index_patterns=patterns,
        wazuh_verify_tls=(verify_raw == "true"),
        wazuh_ca_bundle=os.getenv("WAZUH_CA_BUNDLE", "").strip(),

        # Parametry raportu.
        report_lookback_hours=lookback,
    )

    # -----------------------------------------------------------------
    # Walidacja wymaganych parametrów konfiguracyjnych
    # -----------------------------------------------------------------

    missing = []

    # Weryfikacja adresu API Zabbix.
    if not settings.zabbix_url:
        missing.append("ZABBIX_URL")

    # Weryfikacja danych uwierzytelniających Zabbix.
    # Wymagany jest token API lub komplet loginu i hasła.
    if not (
        settings.zabbix_api_token
        or (
            settings.zabbix_user
            and settings.zabbix_password
        )
    ):
        missing.append(
            "ZABBIX_API_TOKEN lub komplet "
            "ZABBIX_USER i ZABBIX_PASSWORD"
        )

    # Weryfikacja konfiguracji Wazuh Indexer.
    if not settings.wazuh_url:
        missing.append("WAZUH_INDEXER_URL")

    if not settings.wazuh_user:
        missing.append("WAZUH_INDEXER_USER")

    if not settings.wazuh_password:
        missing.append("WAZUH_INDEXER_PASSWORD")

    # Weryfikacja wzorców indeksów.
    if not settings.wazuh_index_patterns:
        missing.append("WAZUH_INDEX_PATTERNS")

    # Zgłoszenie wszystkich brakujących parametrów jednocześnie.
    if missing:
        raise ValueError(
            "Brak wymaganych ustawień w .env: "
            + ", ".join(missing)
        )

    return settings

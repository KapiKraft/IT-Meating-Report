"""
Moduł wazuh_client.py - komunikacja z Wazuh Indexer.

Odpowiada za:
- Nawiązywanie połączenia z Wazuh Indexer.
- Uwierzytelnianie za pomocą HTTP Basic Auth.
- Konfigurację weryfikacji certyfikatów TLS.
- Pobieranie alertów bezpieczeństwa z określonych indeksów.
- Filtrowanie alertów według identyfikatorów reguł Wazuh.
- Pobieranie alertów o wysokim poziomie ważności.
- Obsługę stronicowania wyników za pomocą mechanizmu Scroll API.
- Obsługę błędów komunikacji z serwerem.

Konfiguracja połączenia pobierana jest z obiektu Settings
zdefiniowanego w module app.config.
"""

import logging

import requests
from requests.auth import HTTPBasicAuth

from app.config import Settings


# ---------------------------------------------------------------------
# Konfiguracja loggera
# ---------------------------------------------------------------------

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------
# Identyfikatory reguł Wazuh uwzględnianych w raporcie
# ---------------------------------------------------------------------

# Lista niestandardowych reguł bezpieczeństwa, których alerty
# powinny trafiać do dedykowanych sekcji raportu IT.
REPORT_RULE_IDS = [
    "100200",
    "100201",
    "100202",
    "100203",
    "100210",
    "100211",
    "100212",
    "100220",
    "100221",
    "100230",
    "100231",
    "100232",
    "100233",
    "100240",
    "100250",
]


# ---------------------------------------------------------------------
# Klient komunikacyjny Wazuh Indexer
# ---------------------------------------------------------------------

class WazuhClient:
    """
    Klient odpowiedzialny za komunikację z Wazuh Indexer.

    Klasa wykorzystuje bibliotekę requests do wykonywania zapytań
    HTTP do API OpenSearch, na którym opiera się Wazuh Indexer.

    Konfiguracja połączenia, uwierzytelniania oraz filtrowania
    alertów przekazywana jest za pomocą obiektu Settings.

    Atrybuty:
        base_url (str):
            Adres serwera Wazuh Indexer.

        patterns (list[str]):
            Lista wzorców indeksów przeznaczonych do przeszukiwania.

        lookback_hours (int):
            Liczba godzin wstecz, z których pobierane są alerty.

        verify_tls (bool):
            Informacja o włączonej lub wyłączonej weryfikacji TLS.

        verify (bool | str):
            Konfiguracja weryfikacji certyfikatu TLS.
            Może zawierać ścieżkę do certyfikatu CA.

        session (requests.Session):
            Sesja HTTP wykorzystywana do komunikacji z serwerem.
    """

    def __init__(self, settings: Settings):
        """
        Inicjalizuje klienta Wazuh Indexer.

        Pobiera ustawienia połączenia z obiektu Settings,
        konfiguruje uwierzytelnianie HTTP Basic Auth,
        nagłówki żądań oraz weryfikację certyfikatów TLS.

        Args:
            settings (Settings):
                Obiekt zawierający konfigurację połączenia
                z Wazuh Indexer.
        """

        # Podstawowa konfiguracja połączenia.
        self.base_url = settings.wazuh_url.rstrip("/")
        self.patterns = settings.wazuh_index_patterns
        self.lookback_hours = settings.report_lookback_hours
        self.verify_tls = settings.wazuh_verify_tls

        # Konfiguracja weryfikacji certyfikatu TLS.
        # Jeśli podano własny certyfikat CA, jest on wykorzystywany
        # zamiast domyślnego zestawu certyfikatów systemowych.
        if settings.wazuh_ca_bundle and self.verify_tls:
            self.verify = settings.wazuh_ca_bundle
        else:
            self.verify = self.verify_tls

        # Utworzenie sesji HTTP.
        self.session = requests.Session()

        # Konfiguracja uwierzytelniania do Wazuh Indexer.
        self.session.auth = HTTPBasicAuth(
            settings.wazuh_user,
            settings.wazuh_password,
        )

        # Domyślny format przesyłanych danych.
        self.session.headers.update({
            "Content-Type": "application/json",
        })

    # -----------------------------------------------------------------
    # Pobieranie alertów bezpieczeństwa
    # -----------------------------------------------------------------

    def get_recent_alerts(self) -> list[dict]:
        """
        Pobiera alerty bezpieczeństwa z Wazuh Indexer.

        Wyszukiwanie obejmuje:
        - Alerty powiązane z identyfikatorami REPORT_RULE_IDS.
        - Alerty o poziomie ważności równym lub wyższym niż 12.
        - Zdarzenia z okresu określonego przez REPORT_LOOKBACK_HOURS.

        Wyniki pobierane są od najnowszych do najstarszych.

        W przypadku przekroczenia limitu wyników pojedynczego
        zapytania wykorzystywany jest mechanizm Scroll API,
        który umożliwia pobieranie kolejnych stron danych.

        Returns:
            list[dict]:
                Lista alertów zawierających dane źródłowe
                oraz identyfikatory dokumentów i indeksów.

        Raises:
            ValueError:
                Jeśli konfiguracja nie zawiera odpowiedniego
                wzorca indeksu Wazuh.

            RuntimeError:
                Jeśli serwer zwróci nieprawidłowe dane
                lub błąd OpenSearch.

            requests.RequestException:
                Jeśli wystąpi błąd komunikacji HTTP.
        """

        # -------------------------------------------------------------
        # Przygotowanie indeksów do przeszukiwania
        # -------------------------------------------------------------

        # Uwzględniane są wyłącznie indeksy rozpoczynające się
        # od wazuh-alerts-.
        indices = [
            pattern
            for pattern in self.patterns
            if pattern.startswith("wazuh-alerts-")
        ]

        if not indices:
            raise ValueError(
                "Brak wzorca wazuh-alerts-* w konfiguracji."
            )

        # Połączenie nazw indeksów w format wymagany przez OpenSearch.
        index_path = ",".join(indices)

        # -------------------------------------------------------------
        # Przygotowanie zapytania OpenSearch
        # -------------------------------------------------------------

        payload = {
            "size": 1000,
            "track_total_hits": True,
            "sort": [
                {
                    "@timestamp": {
                        "order": "desc",
                    }
                }
            ],
            "query": {
                "bool": {
                    "filter": [
                        {
                            "range": {
                                "@timestamp": {
                                    "gte": (
                                        f"now-{self.lookback_hours}h"
                                    ),
                                    "lte": "now",
                                }
                            }
                        }
                    ],
                    "should": [
                        {
                            "terms": {
                                "rule.id": REPORT_RULE_IDS,
                            }
                        },
                        {
                            "range": {
                                "rule.level": {
                                    "gte": 12,
                                }
                            }
                        },
                    ],
                    "minimum_should_match": 1,
                }
            },
        }

        alerts = []
        scroll_id = None

        # -------------------------------------------------------------
        # Wykonanie zapytania i pobieranie wyników
        # -------------------------------------------------------------

        try:
            # Pierwsze zapytanie do Wazuh Indexer.
            response = self.session.post(
                f"{self.base_url}/{index_path}/_search",
                params={"scroll": "2m"},
                json=payload,
                timeout=60,
                verify=self.verify,
            )

            # Obsługa błędów odpowiedzi HTTP.
            if not response.ok:
                logger.error(
                    "Wazuh Indexer zwrócił HTTP %s: %s",
                    response.status_code,
                    response.text[:3000],
                )

                response.raise_for_status()

            body = response.json()

            # Sprawdzenie, czy OpenSearch nie zwrócił błędu
            # w treści odpowiedzi.
            if body.get("error"):
                raise RuntimeError(
                    "Błąd OpenSearch: " + str(body["error"])
                )

            # Pobranie identyfikatora sesji stronicowania.
            scroll_id = body.get("_scroll_id")

            # Pobranie pierwszej strony wyników.
            hits_data = body.get("hits", {}).get("hits")

            if not isinstance(hits_data, list):
                raise RuntimeError(
                    "Nieoczekiwany format odpowiedzi OpenSearch."
                )

            # ---------------------------------------------------------
            # Obsługa kolejnych stron wyników
            # ---------------------------------------------------------

            while True:

                # Dodanie pobranych alertów do listy wynikowej.
                for hit in hits_data:
                    source = hit.get("_source", {})

                    alerts.append({
                        **source,
                        "_id": hit.get("_id"),
                        "_index": hit.get("_index"),
                    })

                # Zakończenie pobierania, jeśli nie ma kolejnych
                # wyników lub identyfikatora sesji Scroll API.
                if not hits_data or not scroll_id:
                    break

                # Pobranie kolejnej strony wyników.
                response = self.session.post(
                    f"{self.base_url}/_search/scroll",
                    json={
                        "scroll": "2m",
                        "scroll_id": scroll_id,
                    },
                    timeout=60,
                    verify=self.verify,
                )

                response.raise_for_status()

                body = response.json()

                # Kontrola błędów zwróconych przez OpenSearch.
                if body.get("error"):
                    raise RuntimeError(
                        "Błąd stronicowania OpenSearch: "
                        + str(body["error"])
                    )

                # Aktualizacja identyfikatora sesji.
                scroll_id = body.get(
                    "_scroll_id",
                    scroll_id,
                )

                hits_data = body.get(
                    "hits",
                    {},
                ).get("hits")

                if not isinstance(hits_data, list):
                    raise RuntimeError(
                        "Nieoczekiwany format kolejnej strony wyników."
                    )

        # -------------------------------------------------------------
        # Zamykanie sesji Scroll API
        # -------------------------------------------------------------

        finally:
            # Zwolnienie zasobów OpenSearch po zakończeniu pobierania.
            if scroll_id:
                try:
                    self.session.delete(
                        f"{self.base_url}/_search/scroll",
                        json={
                            "scroll_id": [scroll_id],
                        },
                        timeout=15,
                        verify=self.verify,
                    )

                except requests.RequestException:
                    logger.warning(
                        "Nie udało się zamknąć sesji scroll w OpenSearch."
                    )

        # -------------------------------------------------------------
        # Podsumowanie pobranych danych
        # -------------------------------------------------------------

        logger.info(
            "Wazuh zwrócił %d dokumentów pasujących do raportu.",
            len(alerts),
        )

        return alerts
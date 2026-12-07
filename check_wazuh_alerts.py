
"""Skrypt diagnostyczny do analizy poziomów alertów Wazuh.

Pobiera dane z Wazuh Indexer (OpenSearch) i prezentuje
liczbę alertów w skonfigurowanym przedziale czasowym,
z podziałem na poziomy ważności reguł.
"""

import requests
from requests.auth import HTTPBasicAuth

from app.config import load_settings


def main() -> None:
    """Pobiera i wyświetla statystyki poziomów alertów Wazuh."""
    settings = load_settings()

    # Przygotowanie zapytania OpenSearch.
    # Pobierane są wyłącznie statystyki, bez zwracania dokumentów alertów.
    payload = {
        "size": 0,
        "query": {
            "range": {
                "@timestamp": {
                    "gte": f"now-{settings.report_lookback_hours}h",
                }
            }
        },
        "aggs": {
            "poziomy": {
                "terms": {
                    "field": "rule.level",
                    "size": 20,
                    "order": {
                        "_key": "asc",
                    },
                }
            }
        },
    }

    # Weryfikacja certyfikatu TLS.
    # Jeżeli skonfigurowano własny certyfikat CA, zostanie on wykorzystany.
    verify = (
        settings.wazuh_ca_bundle
        if settings.wazuh_verify_tls and settings.wazuh_ca_bundle
        else settings.wazuh_verify_tls
    )

    # Wysłanie zapytania do Wazuh Indexer.
    response = requests.post(
        f"{settings.wazuh_url}/wazuh-alerts-*/_search",
        auth=HTTPBasicAuth(
            settings.wazuh_user,
            settings.wazuh_password,
        ),
        json=payload,
        headers={
            "Content-Type": "application/json",
        },
        timeout=30,
        verify=verify,
    )

    # Przerwanie działania w przypadku błędu HTTP.
    response.raise_for_status()

    data = response.json()

    # Pobranie zagregowanych wyników według poziomu reguły.
    buckets = (
        data.get("aggregations", {})
        .get("poziomy", {})
        .get("buckets", [])
    )

    # Wyświetlenie całkowitej liczby znalezionych alertów.
    total = (
        data.get("hits", {})
        .get("total", {})
        .get("value", "nieznana")
    )

    print("Liczba alertów w przedziale czasu:", total)
    print("Rozkład poziomów:")

    # Prezentacja liczby alertów dla każdego poziomu ważności.
    for bucket in buckets:
        print(
            f"Poziom {bucket['key']}: "
            f"{bucket['doc_count']}"
        )


if __name__ == "__main__":
    main()

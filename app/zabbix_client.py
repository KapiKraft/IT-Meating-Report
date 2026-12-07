"""
Moduł zabbix_client.py - komunikacja z Zabbix API.

Odpowiada za:
- Nawiązywanie połączenia z Zabbix API.
- Uwierzytelnianie za pomocą tokenu API lub loginu i hasła.
- Wykonywanie zapytań JSON-RPC.
- Pobieranie aktywnych problemów monitorowanych przez Zabbix.
- Pobieranie informacji o hostach i triggerach.
- Filtrowanie problemów według poziomu ważności i czasu wystąpienia.
- Obsługę błędów komunikacji z API.

Konfiguracja połączenia pobierana jest z obiektu Settings
zdefiniowanego w module app.config.
"""

import logging
from datetime import datetime, timedelta, timezone

import requests

from app.config import Settings


# ---------------------------------------------------------------------
# Konfiguracja loggera
# ---------------------------------------------------------------------

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------
# Klient komunikacyjny Zabbix API
# ---------------------------------------------------------------------

class ZabbixClient:
    """
    Klient odpowiedzialny za komunikację z Zabbix API.

    Klasa wykorzystuje protokół JSON-RPC do wykonywania zapytań
    dotyczących aktywnych problemów monitorowanych przez Zabbix.

    Obsługiwane są dwa sposoby uwierzytelniania:
    - Token API przekazywany w nagłówku Authorization.
    - Logowanie za pomocą nazwy użytkownika i hasła.

    Atrybuty:
        url (str): Adres Zabbix API.
        username (str): Nazwa użytkownika Zabbix.
        password (str): Hasło użytkownika Zabbix.
        api_token (str): Token API Zabbix.
        session (requests.Session): Sesja HTTP wykorzystywana
            do komunikacji z API.
    """

    def __init__(self, settings: Settings):
        """
        Inicjalizuje klienta Zabbix API.

        Pobiera dane konfiguracyjne z obiektu Settings,
        tworzy sesję HTTP i przygotowuje nagłówki wymagane
        do komunikacji w formacie JSON-RPC.

        Jeśli skonfigurowano token API, zostaje on automatycznie
        dodany do nagłówka Authorization.

        Args:
            settings (Settings): Konfiguracja połączenia z Zabbix API.
        """

        self.url = settings.zabbix_url
        self.username = settings.zabbix_user
        self.password = settings.zabbix_password
        self.api_token = settings.zabbix_api_token

        # Utworzenie sesji HTTP do komunikacji z Zabbix API.
        self.session = requests.Session()

        # Ustawienie formatu przesyłanych danych.
        self.session.headers.update({
            "Content-Type": "application/json-rpc",
        })

        # Jeśli dostępny jest token API, wykorzystujemy go
        # do uwierzytelniania kolejnych zapytań.
        if self.api_token:
            self.session.headers["Authorization"] = (
                f"Bearer {self.api_token}"
            )

    # -----------------------------------------------------------------
    # Wykonywanie zapytań JSON-RPC
    # -----------------------------------------------------------------

    def _rpc(self, method, params, auth=None):
        """
        Wykonuje zapytanie JSON-RPC do Zabbix API.

        Przygotowuje strukturę zapytania zgodną z JSON-RPC 2.0,
        wysyła żądanie HTTP POST i analizuje odpowiedź serwera.

        W przypadku błędu zwróconego przez Zabbix API zgłaszany
        jest wyjątek RuntimeError zawierający kod błędu,
        komunikat oraz dodatkowe szczegóły.

        Args:
            method (str): Nazwa metody Zabbix API.
            params (dict): Parametry przekazywane do metody API.
            auth (str | None): Token sesji uzyskany podczas logowania.
                Opcjonalny, ponieważ token API może być przekazywany
                bezpośrednio w nagłówku HTTP.

        Returns:
            Any: Wynik zwrócony przez Zabbix API.

        Raises:
            requests.RequestException: W przypadku błędu HTTP.
            RuntimeError: W przypadku błędu zwróconego przez API.
        """

        payload = {
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
            "id": 1,
        }

        # Dodanie tokenu sesji, jeśli jest wymagany.
        if auth is not None:
            payload["auth"] = auth

        response = self.session.post(
            self.url,
            json=payload,
            timeout=20,
        )

        response.raise_for_status()

        body = response.json()

        # Obsługa błędów zwróconych bezpośrednio przez JSON-RPC.
        if body.get("error"):
            error = body["error"]

            raise RuntimeError(
                f"Błąd API Zabbixa: kod={error.get('code')}, "
                f"komunikat={error.get('message')}, "
                f"szczegóły={error.get('data')}"
            )

        return body.get("result")

    # -----------------------------------------------------------------
    # Uwierzytelnianie użytkownika
    # -----------------------------------------------------------------

    def _login(self):
        """
        Loguje użytkownika do Zabbix API.

        Metoda wykorzystywana jest wyłącznie wtedy, gdy
        w konfiguracji nie podano tokenu API.

        Wykorzystuje metodę user.login do uzyskania tokenu sesji.

        Returns:
            str: Token sesji Zabbix.

        Raises:
            RuntimeError: Jeśli API nie zwróci prawidłowego tokenu.
        """

        result = self._rpc(
            "user.login",
            {
                "username": self.username,
                "password": self.password,
            },
        )

        # Weryfikacja poprawności odpowiedzi logowania.
        if not isinstance(result, str) or not result:
            raise RuntimeError(
                "Zabbix nie zwrócił tokenu sesji po zalogowaniu."
            )

        return result

    # -----------------------------------------------------------------
    # Pobieranie aktywnych problemów
    # -----------------------------------------------------------------

    def get_active_problems(self):
        """
        Pobiera aktywne problemy monitorowane przez Zabbix.

        W pierwszej kolejności wykonywane jest uwierzytelnianie,
        jeśli nie skonfigurowano tokenu API.

        Następnie pobierane są aktywne triggery wraz z informacjami
        o hostach, poziomie ważności oraz czasie ostatniej zmiany.

        Po pobraniu wszystkich danych stosowany jest dodatkowy filtr:

        - Problemy o poziomie ważności równym lub wyższym niż 3
          są uwzględniane niezależnie od czasu wystąpienia.
        - Problemy o niższym poziomie ważności są uwzględniane,
          jeśli wystąpiły w ciągu ostatnich 30 dni.

        Returns:
            list[dict]: Lista aktywnych problemów przygotowanych
            do dalszego przetwarzania i umieszczenia w raporcie.

        Raises:
            RuntimeError: W przypadku błędnej odpowiedzi Zabbix API.
            requests.RequestException: W przypadku błędu komunikacji HTTP.
        """

        # -------------------------------------------------------------
        # Uwierzytelnianie
        # -------------------------------------------------------------

        auth = None

        # Jeśli nie skonfigurowano tokenu API,
        # pobieramy token sesji za pomocą loginu i hasła.
        if not self.api_token:
            auth = self._login()

        # -------------------------------------------------------------
        # Pobieranie aktywnych triggerów
        # -------------------------------------------------------------

        result = self._rpc(
            "trigger.get",
            {
                "output": [
                    "triggerid",
                    "description",
                    "priority",
                    "lastchange",
                ],
                "filter": {
                    "value": "1",
                },
                "only_true": True,
                "monitored": True,
                "skipDependent": True,
                "selectHosts": [
                    "host",
                    "name",
                ],
                "expandDescription": True,
                "sortfield": "priority",
                "sortorder": "DESC",
            },
            auth=auth,
        )

        # Kontrola poprawności odpowiedzi API.
        if not isinstance(result, list):
            raise RuntimeError(
                "Nieoczekiwany format odpowiedzi API Zabbixa."
            )

        logger.info(
            "Zabbix API zwróciło %d triggerów.",
            len(result),
        )

        problems = []

        # -------------------------------------------------------------
        # Przetwarzanie pobranych triggerów
        # -------------------------------------------------------------

        # Najpierw przetwarzamy wszystkie pobrane triggery.
        for trigger in result:
            hosts = trigger.get("hosts", [])

            # Przygotowanie listy nazw hostów powiązanych z triggerem.
            host_names = [
                host.get("name", host.get("host", "?"))
                for host in hosts
            ]

            # Rejestrowanie szczegółów triggera w logach aplikacji.
            logger.info(
                "Trigger ID=%s | severity=%s | lastchange=%s "
                "| host=%s | opis=%s",
                trigger.get("triggerid"),
                trigger.get("priority"),
                trigger.get("lastchange"),
                ", ".join(host_names),
                trigger.get("description"),
            )

            # Ujednolicenie struktury danych Zabbix
            # na potrzeby dalszego przetwarzania raportu.
            problems.append({
                "eventid": trigger.get("triggerid"),
                "objectid": trigger.get("triggerid"),
                "name": trigger.get(
                    "description",
                    "Brak opisu",
                ),
                "severity": trigger.get("priority", 0),
                "clock": trigger.get("lastchange", ""),
                "hosts": hosts,
                "triggerid": trigger.get("triggerid"),
            })

        # -------------------------------------------------------------
        # Filtrowanie problemów według ważności i czasu
        # -------------------------------------------------------------

        # Określenie okresu, z którego uwzględniane są
        # problemy o poziomie ważności niższym niż Average.
        lookback_days = 30

        cutoff = (
            datetime.now(timezone.utc)
            - timedelta(days=lookback_days)
        )

        cutoff_timestamp = int(cutoff.timestamp())

        # Problemy o poziomie ważności 3 lub wyższym
        # pozostają w raporcie niezależnie od daty wystąpienia.
        #
        # Problemy o niższym poziomie ważności uwzględniane są
        # tylko wtedy, gdy wystąpiły w ciągu ostatnich 30 dni.
        filtered_problems = [
            problem
            for problem in problems
            if (
                int(problem.get("severity", 0)) >= 3
                or (
                    str(problem.get("clock", "")).isdigit()
                    and int(problem["clock"]) >= cutoff_timestamp
                )
            )
        ]

        # -------------------------------------------------------------
        # Podsumowanie pobranych i przefiltrowanych danych
        # -------------------------------------------------------------

        logger.info(
            "Zabbix: %d aktywnych triggerów, "
            "%d po filtrze (%d dni dla poziomów poniżej Average).",
            len(problems),
            len(filtered_problems),
            lookback_days,
        )

        return filtered_problems
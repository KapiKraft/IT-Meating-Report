"""
Moduł storage.py - przechowywanie historii problemów i alertów IT.

Odpowiada za:
- Tworzenie i obsługę lokalnej bazy danych SQLite.
- Przechowywanie historii wykrytych problemów z Zabbix i Wazuh.
- Rozpoznawanie nowych i wcześniej wykrytych zdarzeń.
- Zapisywanie czasu pierwszego i ostatniego wystąpienia problemu.
- Obliczanie czasu, jaki upłynął od pierwszego wykrycia zdarzenia.
- Aktualizowanie informacji o aktywnych problemach.

Dane przechowywane są w pliku report_history.sqlite3
znajdującym się w katalogu data projektu.
"""

import json
import sqlite3

from datetime import datetime, timezone
from pathlib import Path


# ---------------------------------------------------------------------
# Konfiguracja bazy danych
# ---------------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "data" / "report_history.sqlite3"


# ---------------------------------------------------------------------
# Połączenie z bazą danych
# ---------------------------------------------------------------------

def get_connection() -> sqlite3.Connection:
    """
    Tworzy połączenie z lokalną bazą historii raportów.

    Jeśli katalog data nie istnieje, zostaje automatycznie utworzony.

    Podczas inicjalizacji sprawdzana jest również obecność tabeli
    problems. Jeśli tabela nie istnieje, zostaje utworzona.

    Struktura tabeli:
    - source: źródło danych, np. zabbix lub wazuh.
    - problem_id: unikalny identyfikator problemu.
    - first_seen: data pierwszego wykrycia problemu.
    - last_seen: data ostatniego wykrycia problemu.
    - last_status: ostatni zapisany status problemu.
    - details: szczegółowe dane problemu w formacie JSON.

    Klucz główny składa się z pól source i problem_id.

    Returns:
        sqlite3.Connection:
            Połączenie z bazą danych SQLite.
    """

    # Utworzenie katalogu przechowującego bazę danych.
    DB_PATH.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    # Otwarcie połączenia z bazą SQLite.
    connection = sqlite3.connect(DB_PATH)

    # Umożliwia dostęp do kolumn wyników zapytań
    # zarówno przez indeks, jak i nazwę kolumny.
    connection.row_factory = sqlite3.Row

    # Utworzenie tabeli historii, jeśli jeszcze nie istnieje.
    connection.execute("""
        CREATE TABLE IF NOT EXISTS problems (
            source TEXT NOT NULL,
            problem_id TEXT NOT NULL,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            last_status TEXT NOT NULL,
            details TEXT NOT NULL,
            PRIMARY KEY (source, problem_id)
        )
    """)

    connection.commit()

    return connection


# ---------------------------------------------------------------------
# Aktualizacja historii problemów
# ---------------------------------------------------------------------

def update_history(
    source: str,
    problems: list[dict],
) -> list[dict]:
    """
    Aktualizuje historię problemów i wzbogaca dane o dodatkowe informacje.

    Dla każdego problemu sprawdzane jest, czy występował już wcześniej
    w lokalnej bazie danych.

    Na podstawie historii przypisywane są dodatkowe pola:

    - is_new: informacja, czy problem został wykryty po raz pierwszy.
    - first_seen: data i czas pierwszego wykrycia problemu.
    - duration_seconds: czas od pierwszego wykrycia wyrażony w sekundach.

    Jeśli problem istnieje już w bazie, aktualizowane są informacje
    o ostatnim wystąpieniu, statusie oraz szczegółach zdarzenia.

    Identyfikator problemu pobierany jest kolejno z pól eventid
    lub _id. Problemy bez identyfikatora są pomijane.

    Args:
        source (str):
            Źródło danych, np. "zabbix" lub "wazuh".

        problems (list[dict]):
            Lista problemów lub alertów wymagających aktualizacji historii.

    Returns:
        list[dict]:
            Lista problemów wzbogaconych o informacje historyczne.
    """

    # Aktualny czas w strefie UTC.
    now = datetime.now(timezone.utc)
    now_text = now.isoformat()

    results = []

    # Połączenie z bazą danych.
    # Kontekst with zapewnia zatwierdzanie transakcji
    # lub wycofywanie zmian w przypadku błędu.
    with get_connection() as connection:

        for problem in problems:

            # Pobranie identyfikatora zdarzenia.
            # Zabbix wykorzystuje eventid, natomiast Wazuh może używać _id.
            problem_id = str(
                problem.get("eventid")
                or problem.get("_id")
                or ""
            )

            # Pomijanie zdarzeń bez identyfikatora.
            if not problem_id:
                continue

            # ---------------------------------------------------------
            # Sprawdzenie historii problemu
            # ---------------------------------------------------------

            row = connection.execute(
                """
                SELECT first_seen
                FROM problems
                WHERE source = ? AND problem_id = ?
                """,
                (source, problem_id),
            ).fetchone()

            # Jeśli rekord nie istnieje, problem jest traktowany
            # jako nowo wykryte zdarzenie.
            is_new = row is None

            # Pobranie daty pierwszego wykrycia.
            # Dla nowych problemów zapisywany jest aktualny czas.
            first_seen = (
                row["first_seen"]
                if row
                else now_text
            )

            # ---------------------------------------------------------
            # Obliczanie czasu trwania problemu
            # ---------------------------------------------------------

            try:
                first_time = datetime.fromisoformat(first_seen)

                duration_seconds = max(
                    0,
                    int((now - first_time).total_seconds()),
                )

            except (TypeError, ValueError):
                # W przypadku nieprawidłowego znacznika czasu
                # czas trwania przyjmuje wartość 0.
                duration_seconds = 0

            # ---------------------------------------------------------
            # Przygotowanie danych wzbogaconych o historię
            # ---------------------------------------------------------

            enriched = {
                **problem,
                "is_new": is_new,
                "first_seen": first_seen,
                "duration_seconds": duration_seconds,
            }

            results.append(enriched)

            # ---------------------------------------------------------
            # Zapis lub aktualizacja rekordu w bazie danych
            # ---------------------------------------------------------

            # INSERT dodaje nowy problem.
            # ON CONFLICT aktualizuje istniejący rekord,
            # nie zmieniając daty jego pierwszego wykrycia.
            connection.execute(
                """
                INSERT INTO problems (
                    source,
                    problem_id,
                    first_seen,
                    last_seen,
                    last_status,
                    details
                )
                VALUES (?, ?, ?, ?, ?, ?)

                ON CONFLICT(source, problem_id) DO UPDATE SET
                    last_seen = excluded.last_seen,
                    last_status = excluded.last_status,
                    details = excluded.details
                """,
                (
                    source,
                    problem_id,
                    first_seen,
                    now_text,
                    "active",
                    json.dumps(
                        problem,
                        ensure_ascii=False,
                    ),
                ),
            )

        # Zatwierdzenie wszystkich zmian w bazie danych.
        connection.commit()

    return results
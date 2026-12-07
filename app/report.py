"""
Moduł report.py - generowanie raportu IT w formacie HTML.

Odpowiada za:
- Przygotowanie danych z systemu Zabbix do prezentacji.
- Przypisywanie kategorii problemom systemowym.
- Określanie poziomów ważności problemów.
- Obliczanie czasu trwania problemów.
- Sortowanie problemów według priorytetu.
- Przekazywanie alertów Wazuh do szablonu HTML.
- Generowanie i zapisywanie raportu HTML.

Raport generowany jest na podstawie szablonu report.html
znajdującego się w katalogu templates.
"""

from datetime import datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from app.filters import categorize_problem, get_duration


# ---------------------------------------------------------------------
# Konfiguracja ścieżek projektu
# ---------------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent.parent
TEMPLATE_DIR = BASE_DIR / "templates"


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
# Generowanie raportu HTML
# ---------------------------------------------------------------------

def render_report(
    zabbix_problems: list[dict],
    wazuh_alerts: list[dict],
    wazuh_groups: list[dict] | None = None,
    output_path: Path | None = None,
) -> Path:
    """
    Przygotowuje dane i generuje raport IT w formacie HTML.

    Dane z Zabbix są dodatkowo przetwarzane przed przekazaniem
    do szablonu. Alerty Wazuh i ich grupy przekazywane są
    bezpośrednio do mechanizmu renderowania Jinja2.

    Args:
        zabbix_problems (list[dict]):
            Lista problemów pobranych z systemu Zabbix.

        wazuh_alerts (list[dict]):
            Lista alertów bezpieczeństwa z systemu Wazuh.

        wazuh_groups (list[dict] | None):
            Opcjonalna lista pogrupowanych alertów bezpieczeństwa.

        output_path (Path | None):
            Opcjonalna ścieżka docelowa raportu.
            Jeśli nie zostanie podana, raport zapisany zostanie
            w katalogu data projektu.

    Returns:
        Path:
            Ścieżka do wygenerowanego pliku HTML.
    """

    # -----------------------------------------------------------------
    # Inicjalizacja środowiska Jinja2
    # -----------------------------------------------------------------

    # Konfiguracja silnika szablonów odpowiedzialnego za generowanie HTML.
    # Autoescape zabezpiecza dane dynamiczne przed wstrzyknięciem HTML.
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=select_autoescape(["html", "xml"]),
    )

    # Wczytanie głównego szablonu raportu.
    template = env.get_template("report.html")

    # -----------------------------------------------------------------
    # Przygotowanie problemów z Zabbix
    # -----------------------------------------------------------------

    prepared_zabbix = []

    for problem in zabbix_problems:
        hosts = problem.get("hosts", [])

        # Pobranie nazwy hosta.
        host = (
            hosts[0].get(
                "name",
                hosts[0].get("host", "Nieznany host"),
            )
            if hosts
            else "Nieznany host"
        )

        # Konwersja poziomu ważności na liczbę całkowitą.
        # W przypadku nieprawidłowych danych przyjmowana jest wartość 0.
        try:
            severity = int(problem.get("severity", 0))
        except (TypeError, ValueError):
            severity = 0

        # Przygotowanie ujednoliconej struktury danych
        # wykorzystywanej przez szablon HTML.
        prepared_zabbix.append({
            "category": categorize_problem(problem),
            "host": host,
            "name": problem.get("name", "Brak opisu"),
            "severity": severity,
            "severity_name": SEVERITY_NAMES.get(
                severity,
                "Nieznana",
            ),
            "duration": get_duration(
                problem.get("clock", "")
            ),
            "acknowledged": (
                str(problem.get("acknowledged", "0")) == "1"
            ),
            "is_new": problem.get("is_new", False),
        })

    # -----------------------------------------------------------------
    # Sortowanie problemów według priorytetu
    # -----------------------------------------------------------------

    # Najpierw prezentowane są problemy o najwyższej ważności.
    # Przy jednakowej ważności wyżej znajdują się nowe problemy.
    prepared_zabbix.sort(
        key=lambda item: (
            item["severity"],
            item["is_new"],
        ),
        reverse=True,
    )

    # -----------------------------------------------------------------
    # Renderowanie szablonu HTML
    # -----------------------------------------------------------------

    html = template.render(
        # Data i czas wygenerowania raportu w lokalnej strefie czasowej.
        generated_at=datetime.now().astimezone().strftime(
            "%Y-%m-%d %H:%M %Z"
        ),

        # Do raportu przekazywanych jest maksymalnie 10 problemów Zabbix.
        zabbix=prepared_zabbix[:10],

        # Do raportu przekazywanych jest maksymalnie 10 alertów Wazuh.
        wazuh=wazuh_alerts[:10],

        # Przekazanie grup alertów bezpieczeństwa.
        # Jeśli grupy nie zostały podane, wykorzystywana jest pusta lista.
        wazuh_groups=wazuh_groups or [],

        # Liczba nowych problemów wykrytych przez Zabbix.
        new_count=sum(
            1
            for item in prepared_zabbix
            if item["is_new"]
        ),
    )

    # -----------------------------------------------------------------
    # Zapis wygenerowanego raportu
    # -----------------------------------------------------------------

    # Jeśli nie określono własnej ścieżki, raport zapisywany jest
    # domyślnie w katalogu data/report.html.
    destination = output_path or (
        BASE_DIR / "data" / "report.html"
    )

    # Utworzenie katalogu docelowego, jeśli jeszcze nie istnieje.
    destination.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    # Zapis raportu z kodowaniem UTF-8.
    destination.write_text(
        html,
        encoding="utf-8",
    )

    return destination
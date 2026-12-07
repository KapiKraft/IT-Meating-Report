"""
Moduł security_filters.py - filtrowanie i klasyfikacja alertów bezpieczeństwa.

Odpowiada za:
- Wykluczanie nieistotnych alertów bezpieczeństwa.
- Rozpoznawanie ważnych zdarzeń na podstawie słów kluczowych.
- Przypisywanie kategorii alertom na podstawie identyfikatorów reguł Wazuh.
- Weryfikację podejrzanych reguł pocztowych.
- Filtrowanie alertów według poziomu ważności.
- Określanie priorytetu alertów na potrzeby sortowania raportu.

Moduł współpracuje z systemem Wazuh i jest wykorzystywany
przez główny moduł aplikacji main.py.
"""

import json


# ---------------------------------------------------------------------
# Konfiguracja wykluczonych alertów bezpieczeństwa
# ---------------------------------------------------------------------

# Frazy wskazujące na zdarzenia, które nie powinny trafiać do raportu.
# Obejmują między innymi rutynowe skanowania podatności i roboty WWW.
EXCLUDED_SECURITY_TERMS = (
    "cve-",
    "vulnerability detected",
    "vulnerability scan",
    "web scan",
    "web crawler",
    "routine inbox rule",
)


# ---------------------------------------------------------------------
# Słowa kluczowe ważnych zdarzeń bezpieczeństwa
# ---------------------------------------------------------------------

# Kategorie oraz odpowiadające im frazy wykorzystywane
# do rozpoznawania istotnych zdarzeń bezpieczeństwa.
IMPORTANT_EVENT_KEYWORDS = {
    "Utworzenie konta": (
        "user account created",
        "account created",
        "new user",
        "user was created",
    ),
    "Zmiany uprawnień": (
        "privilege escalation",
        "administrator added",
        "added to administrators",
        "group membership changed",
        "user added to group",
        "role changed",
        "role assignment",
        "permission changed",
    ),
    "Microsoft 365 / Entra": (
        "microsoft entra",
        "azure ad",
        "microsoft 365",
        "application consent",
        "consent granted",
        "service principal",
    ),
    "Czyszczenie logów": (
        "event log cleared",
        "audit log cleared",
        "security log cleared",
        "log was cleared",
    ),
    "Nieudane logowania": (
        "multiple failed login",
        "repeated failed login",
        "brute force",
        "too many authentication failures",
        "repeated authentication failures",
    ),
}


# ---------------------------------------------------------------------
# Słowa kluczowe podejrzanych reguł pocztowych
# ---------------------------------------------------------------------

# Frazy wskazujące na potencjalnie niebezpieczne działania
# związane z automatycznymi regułami skrzynek pocztowych.
RISKY_INBOX_KEYWORDS = (
    "external forwarding",
    "forwarding to external",
    "auto-forward",
    "automatic forwarding",
    "delete messages",
    "hide messages",
    "redirect to external",
)


# ---------------------------------------------------------------------
# Kategorie alertów przypisane do reguł Wazuh
# ---------------------------------------------------------------------

# Mapowanie identyfikatorów niestandardowych reguł Wazuh
# na czytelne nazwy kategorii wykorzystywane w raporcie IT.
#
# Reguły te mają pierwszeństwo przed ogólnymi filtrami alertów.
REPORT_RULE_CATEGORIES = {
    "100200": "VPN — błędne logowania z jednego IP",
    "100201": "VPN — błędne logowania na jedno konto",
    "100202": "FortiGate — zablokowany ruch (statystyka)",
    "100203": "FortiGate — zdarzenie systemowe/administracyjne",
    "100210": "M365 — udane logowanie, IsCompliant=False",
    "100211": "M365 — błędne logowania na konto",
    "100212": "M365 — błędne logowania z IP",
    "100220": "M365 — operacja administracyjna",
    "100221": "M365 — podejrzana reguła pocztowa",
    "100230": "Windows — wyczyszczenie dziennika",
    "100231": "Windows/AD — zmiana konta lub grupy",
    "100232": "Windows/AD — blokada konta",
    "100233": "Windows/AD — korelacja wielu blokad",
    "100240": "FIM — seria zmian plików",
    "100250": "WWW — seria błędów z jednego IP (statystyka)",
}


# ---------------------------------------------------------------------
# Przygotowanie tekstu alertu do analizy
# ---------------------------------------------------------------------

def get_alert_text(alert: dict) -> str:
    """
    Łączy najważniejsze informacje z alertu w jeden ciąg tekstowy.

    Przygotowany tekst jest wykorzystywany podczas wyszukiwania
    słów kluczowych i klasyfikacji zdarzeń bezpieczeństwa.

    Uwzględniane są:
    - Opis i identyfikator reguły Wazuh.
    - Nazwa agenta.
    - Pełny log zdarzenia.
    - Wiadomość alertu.
    - Dane szczegółowe zdarzenia.
    - Grupy przypisane do reguły.

    Args:
        alert (dict): Słownik zawierający dane alertu Wazuh.

    Returns:
        str: Połączony tekst zapisany małymi literami,
        gotowy do wyszukiwania słów kluczowych.
    """

    rule = alert.get("rule") or {}
    agent = alert.get("agent") or {}

    # Pobranie najważniejszych informacji z alertu.
    parts = [
        str(rule.get("description", "")),
        str(rule.get("id", "")),
        str(agent.get("name", "")),
        str(alert.get("full_log", "")),
        str(alert.get("message", "")),
        json.dumps(
            alert.get("data", {}),
            ensure_ascii=False,
        ),
        " ".join(
            str(group)
            for group in rule.get("groups", [])
        ),
    ]

    # Normalizacja tekstu ułatwia porównywanie fraz
    # bez uwzględniania wielkości liter.
    return " ".join(parts).casefold()


# ---------------------------------------------------------------------
# Klasyfikacja alertów bezpieczeństwa
# ---------------------------------------------------------------------

def classify_alert(alert: dict) -> str | None:
    """
    Określa kategorię alertu bezpieczeństwa na podstawie jego danych.

    Klasyfikacja odbywa się według następującej kolejności:
    1. Sprawdzenie identyfikatora niestandardowej reguły Wazuh.
    2. Odrzucenie alertów zawierających wykluczone frazy.
    3. Analiza reguł dotyczących skrzynek pocztowych.
    4. Sprawdzenie poziomu ważności alertu.

    Args:
        alert (dict): Słownik zawierający dane alertu Wazuh.

    Returns:
        str | None:
            Nazwa przypisanej kategorii alertu.
            None oznacza, że alert nie powinien trafić do raportu.
    """

    rule = alert.get("rule") or {}

    # Pobranie identyfikatora reguły Wazuh.
    rule_id = str(rule.get("id", ""))

    # -----------------------------------------------------------------
    # Obsługa niestandardowych reguł raportowych
    # -----------------------------------------------------------------

    # Dedykowane reguły mają pierwszeństwo przed ogólnymi filtrami.
    if rule_id in REPORT_RULE_CATEGORIES:
        return REPORT_RULE_CATEGORIES[rule_id]

    # -----------------------------------------------------------------
    # Pobranie poziomu ważności alertu
    # -----------------------------------------------------------------

    try:
        level = int(rule.get("level", 0))
    except (TypeError, ValueError):
        level = 0

    # Przygotowanie tekstu alertu do dalszej analizy.
    text = get_alert_text(alert)

    # -----------------------------------------------------------------
    # Wykluczanie nieistotnych zdarzeń
    # -----------------------------------------------------------------

    # Pomijanie rutynowych skanowań i innych wykluczonych zdarzeń.
    if any(
        term in text
        for term in EXCLUDED_SECURITY_TERMS
    ):
        return None

    # -----------------------------------------------------------------
    # Analiza reguł skrzynek pocztowych
    # -----------------------------------------------------------------

    # Zwykłe reguły skrzynki pocztowej nie są raportowane.
    # Wyjątkiem są reguły wskazujące na potencjalnie niebezpieczne
    # przekierowania lub inne podejrzane operacje.
    if "inbox rule" in text or "mailbox rule" in text:
        if any(
            term in text
            for term in RISKY_INBOX_KEYWORDS
        ):
            return "Podejrzana reguła pocztowa"

        return None

    # -----------------------------------------------------------------
    # Filtrowanie według poziomu ważności
    # -----------------------------------------------------------------

    # Alerty o poziomie 12 lub wyższym trafiają do kategorii ogólnej.
    if level >= 12:
        return "Pozostałe alerty poziomu ≥12"

    # Alert nie spełnia żadnego z kryteriów raportowania.
    return None


# ---------------------------------------------------------------------
# Określanie priorytetu alertu
# ---------------------------------------------------------------------

def get_alert_priority(alert: dict) -> int:
    """
    Zwraca poziom ważności alertu Wazuh.

    Wartość wykorzystywana jest do sortowania alertów
    według priorytetu przed umieszczeniem ich w raporcie.

    Args:
        alert (dict): Słownik zawierający dane alertu Wazuh.

    Returns:
        int: Poziom ważności reguły.
        W przypadku braku poprawnej wartości zwracane jest 0.
    """

    try:
        return int(
            (alert.get("rule") or {}).get("level", 0)
        )
    except (TypeError, ValueError):
        return 0

"""Testy jednostkowe modułu przechowywania historii raportów IT."""

from app.storage import update_history


def test_first_alert_is_new(tmp_path, monkeypatch):
    """
    Sprawdza, czy pierwsze wystąpienie alertu zostaje oznaczone
    jako nowe oraz otrzymuje datę pierwszego wykrycia.

    Tymczasowa baza danych izoluje test od danych produkcyjnych.
    """
    import app.storage as storage

    monkeypatch.setattr(
        storage,
        "DB_PATH",
        tmp_path / "test_history.sqlite3",
    )

    alerts = [
        {
            "_id": "wazuh-test-001",
            "rule": {"id": "100200"},
            "description": "Test alert",
        }
    ]

    result = update_history("wazuh", alerts)

    assert len(result) == 1
    assert result[0]["is_new"] is True
    assert result[0]["first_seen"]
    assert result[0]["duration_seconds"] >= 0


def test_repeated_alert_is_known(tmp_path, monkeypatch):
    """
    Sprawdza, czy ponownie wykryty alert zostaje oznaczony
    jako znany i zachowuje pierwotną datę pierwszego wykrycia.
    """
    import app.storage as storage

    monkeypatch.setattr(
        storage,
        "DB_PATH",
        tmp_path / "test_history.sqlite3",
    )

    alert = {
        "_id": "wazuh-test-002",
        "rule": {"id": "100200"},
        "description": "Repeated test alert",
    }

    # Pierwsze wykrycie alertu powinno zostać oznaczone jako nowe.
    first_result = update_history("wazuh", [alert])

    # Drugie wykrycie powinno rozpoznać alert jako już istniejący.
    second_result = update_history("wazuh", [alert])

    assert first_result[0]["is_new"] is True
    assert second_result[0]["is_new"] is False

    # Data pierwszego wykrycia nie powinna ulegać zmianie.
    assert (
        first_result[0]["first_seen"]
        == second_result[0]["first_seen"]
    )


def test_same_id_in_different_sources_is_independent(
    tmp_path,
    monkeypatch,
):
    """
    Sprawdza, czy identyczne identyfikatory problemów pochodzące
    z różnych systemów (Zabbix i Wazuh) są przechowywane niezależnie.

    Historia zdarzeń jest rozdzielana na podstawie źródła i ID.
    """
    import app.storage as storage

    monkeypatch.setattr(
        storage,
        "DB_PATH",
        tmp_path / "test_history.sqlite3",
    )

    alert = {
        "_id": "shared-test-id",
        "description": "Test",
    }

    # Zapis zdarzenia w historii Zabbixa.
    zabbix_result = update_history("zabbix", [alert])

    # Ten sam identyfikator w Wazuh powinien być traktowany niezależnie.
    wazuh_result = update_history("wazuh", [alert])

    assert zabbix_result[0]["is_new"] is True
    assert wazuh_result[0]["is_new"] is True

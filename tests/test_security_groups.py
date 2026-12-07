
"""Testy jednostkowe modułu grupowania alertów bezpieczeństwa."""

from app.security_groups import group_security_alerts


def make_alert(timestamp: str, ip: str) -> dict:
    """
    Tworzy przykładowy alert Wazuh dotyczący nieudanego logowania VPN.

    Args:
        timestamp: Data i czas wystąpienia alertu.
        ip: Adres IP, z którego pochodzi próba logowania.

    Returns:
        dict: Przykładowy alert w strukturze zgodnej z Wazuh.
    """
    return {
        "@timestamp": timestamp,
        "rule": {
            "id": "100200",
            "level": 12,
            "description": "VPN failed login",
        },
        "agent": {
            "name": "vpn-01",
        },
        "data": {
            "srcip": ip,
        },
    }


def test_repeated_alerts_are_grouped():
    """
    Sprawdza, czy powtarzające się alerty z tego samego adresu IP
    zostają połączone w jedną grupę.
    """
    alerts = [
        make_alert("2026-10-22T08:00:00Z", "192.0.2.10"),
        make_alert("2026-10-22T08:05:00Z", "192.0.2.10"),
    ]

    result = group_security_alerts(alerts)

    assert len(result) == 1
    assert result[0]["count"] == 2
    assert result[0]["rule_id"] == "100200"
    assert result[0]["host"] == "vpn-01"
    assert result[0]["identity"] == "192.0.2.10"
    assert result[0]["category"] == (
        "VPN — błędne logowania z jednego IP"
    )


def test_different_ips_create_separate_groups():
    """
    Sprawdza, czy alerty pochodzące z różnych adresów IP
    są przypisywane do oddzielnych grup.
    """
    alerts = [
        make_alert("2026-10-22T08:00:00Z", "192.0.2.10"),
        make_alert("2026-10-22T08:05:00Z", "192.0.2.11"),
    ]

    result = group_security_alerts(alerts)

    assert len(result) == 2
    assert all(group["count"] == 1 for group in result)

    assert {group["identity"] for group in result} == {
        "192.0.2.10",
        "192.0.2.11",
    }


def test_missing_ip_and_timestamp_do_not_crash():
    """
    Sprawdza obsługę alertów, w których brakuje adresu IP
    oraz znacznika czasu zdarzenia.

    Brakujące wartości powinny zostać zastąpione wartościami
    domyślnymi, bez przerywania działania funkcji.
    """
    alerts = [
        {
            "rule": {
                "id": "100200",
                "level": 12,
                "description": "VPN failed login",
            },
            "agent": {
                "name": "vpn-01",
            },
            "data": {},
        }
    ]

    result = group_security_alerts(alerts)

    assert len(result) == 1
    assert result[0]["count"] == 1
    assert result[0]["identity"] == "Nieznane"
    assert result[0]["first_seen"] == "Nieznany"
    assert result[0]["last_seen"] == "Nieznany"

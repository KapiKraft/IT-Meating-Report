"""
Moduł email_sender.py - wysyłanie wiadomości e-mail.

Odpowiada za:
- Odczytywanie konfiguracji serwera SMTP z pliku .env.
- Weryfikację wymaganych danych uwierzytelniających.
- Przygotowywanie wiadomości e-mail.
- Nawiązywanie bezpiecznego połączenia SMTP z wykorzystaniem STARTTLS.
- Uwierzytelnianie na serwerze pocztowym.
- Wysyłanie wiadomości testowych oraz raportów IT.

Moduł odpowiada za obsługę wysyłki poczty elektronicznej
w aplikacji raportującej IT.
"""

import os
import smtplib
import ssl

from email.message import EmailMessage

from dotenv import load_dotenv


# ---------------------------------------------------------------------
# Ładowanie konfiguracji środowiskowej
# ---------------------------------------------------------------------

# Wczytanie zmiennych środowiskowych z pliku .env.
load_dotenv()


# ---------------------------------------------------------------------
# Wysyłanie testowej wiadomości e-mail
# ---------------------------------------------------------------------

def send_test_email() -> None:
    """
    Wysyła testową wiadomość e-mail za pośrednictwem serwera SMTP.

    Konfiguracja pobierana jest ze zmiennych środowiskowych:

    - SMTP_HOST: adres serwera SMTP.
    - SMTP_PORT: port serwera SMTP.
    - SMTP_USER: nazwa użytkownika do uwierzytelniania.
    - SMTP_PASSWORD: hasło do konta pocztowego.
    - SMTP_FROM: adres nadawcy wiadomości.
    - SMTP_TO: adres odbiorcy wiadomości.

    Jeśli SMTP_HOST lub SMTP_PORT nie zostaną zdefiniowane,
    wykorzystywane są domyślne wartości dla Microsoft 365.

    Po przygotowaniu wiadomości nawiązywane jest połączenie
    z serwerem SMTP, uruchamiany jest STARTTLS, a następnie
    wykonywane jest uwierzytelnianie i wysyłanie wiadomości.

    Raises:
        ValueError:
            Jeśli brakuje wymaganych ustawień SMTP.

        smtplib.SMTPException:
            Jeśli wystąpi błąd podczas komunikacji z serwerem SMTP.

        OSError:
            Jeśli wystąpi problem z połączeniem sieciowym.
    """

    # -------------------------------------------------------------
    # Pobieranie konfiguracji SMTP
    # -------------------------------------------------------------

    host = os.getenv(
        "SMTP_HOST",
        "smtp.office365.com",
    )

    port = int(
        os.getenv("SMTP_PORT", "587")
    )

    username = os.getenv("SMTP_USER")
    password = os.getenv("SMTP_PASSWORD")
    sender = os.getenv("SMTP_FROM")
    recipient = os.getenv("SMTP_TO")

    # -------------------------------------------------------------
    # Weryfikacja wymaganych ustawień
    # -------------------------------------------------------------

    # Sprawdzenie, czy wszystkie wymagane dane zostały
    # zdefiniowane w pliku .env.
    missing = [
        name
        for name, value in {
            "SMTP_USER": username,
            "SMTP_PASSWORD": password,
            "SMTP_FROM": sender,
            "SMTP_TO": recipient,
        }.items()
        if not value
    ]

    if missing:
        raise ValueError(
            "Brak ustawień w pliku .env: "
            + ", ".join(missing)
        )

    # -------------------------------------------------------------
    # Przygotowanie wiadomości e-mail
    # -------------------------------------------------------------

    message = EmailMessage()

    message["Subject"] = "Test wysyłki raportu IT"
    message["From"] = sender
    message["To"] = recipient

    # Treść testowej wiadomości.
    message.set_content(
        "To jest testowa wiadomość z aplikacji raportującej IT.\n"
        "Jeśli ją otrzymujesz, wysyłka SMTP działa."
    )

    # -------------------------------------------------------------
    # Nawiązywanie bezpiecznego połączenia SMTP
    # -------------------------------------------------------------

    # Utworzenie domyślnego kontekstu SSL/TLS,
    # który weryfikuje certyfikat serwera.
    context = ssl.create_default_context()

    # Otwarcie połączenia SMTP.
    # Po zakończeniu operacji połączenie zostanie automatycznie
    # zamknięte dzięki zastosowaniu menedżera kontekstu.
    with smtplib.SMTP(
        host,
        port,
        timeout=20,
    ) as server:

        # Identyfikacja klienta SMTP.
        server.ehlo()

        # Rozpoczęcie szyfrowanego połączenia STARTTLS.
        server.starttls(context=context)

        # Ponowna identyfikacja po ustanowieniu szyfrowania.
        server.ehlo()

        # Uwierzytelnianie na serwerze pocztowym.
        server.login(
            username,
            password,
        )

        # Wysłanie przygotowanej wiadomości.
        server.send_message(message)

    # -------------------------------------------------------------
    # Potwierdzenie zakończenia operacji
    # -------------------------------------------------------------

    print(
        f"Wiadomość testowa wysłana do: {recipient}"
    )


# ---------------------------------------------------------------------
# Punkt wejścia modułu
# ---------------------------------------------------------------------

if __name__ == "__main__":
    send_test_email()
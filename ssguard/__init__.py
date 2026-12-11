"""SSGuard – żywy monitor połączeń sieciowych (odpowiednik `ss -tunap` w czasie rzeczywistym).

Co N sekund zrzuca tablicę gniazd (tcp/udp), wykrywa NOWE połączenia i nasłuchy,
ocenia ryzyko regułami (zdalny adres publiczny, podejrzane porty, procesy
z katalogów tymczasowych, usunięte binarki) i alarmuje: kolorowy terminal,
powiadomienia desktopowe, log JSONL oraz opcjonalny zewnętrzny hook.
"""

__version__ = "1.1.0"

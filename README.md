# SSGuard 🔭 — żywy monitor połączeń z wykrywaniem intruzów

**`ss -tunap`, ale na żywo.** SSGuard co kilka sekund zrzuca tablicę gniazd TCP/UDP,
wykrywa **nowe połączenia i nowe porty nasłuchu**, ocenia ryzyko regułami
(Internet, podejrzane porty, procesy z `/tmp`, usunięte binarki) i **alarmuje**:
kolorowy terminal, powiadomienia desktopowe, log JSONL, opcjonalnie Twój własny skrypt.

```text
SSGUARD ▏ pon, 02 lis 2026, 16:03 ▏ gniazda: 42 ▏ nasłuchy: 14 ▏ wejściowe: 1 ▏ alarmy w sesji: 2
────────────────────────────────────────────────────────────────────────────────
PRO  LOKALNIE              ZDALNIE               KIER.      PROCES                 POZIOM       UZASADNIENIE
tcp  127.0.0.1:8099         127.0.0.1:43520       wejściowe  xmrig(12)              KRYTYCZNY    proces działa z katalogu ty…
tcp  192.168.1.20:22        45.148.10.12:4444     wejściowe  sshd(812)              OSTRZEŻENIE  przychodzące z Internetu…
tcp  192.168.100.22:52878   142.251.9.188:5228    wychodzące (?)                    INFO         zdalny adres publiczny (Int…
────────────────────────────────────────────────────────────────────────────────
OSTATNIE ZDARZENIA
 16:03:21 ALARM          KRYTYCZNY   tcp 127.0.0.1:8099 → 0.0.0.0:0 [nasłuch] xmrig(12) — nowy nasłuch…
 16:03:22 NOWE           INFO        tcp 127.0.0.1:43520 → 127.0.0.1:8099 [wychodzące] python3(15)
```

---

## Możliwości

- 📡 **Live tabela** wszystkich gniazd tcp/udp (jak `ss -tunap`, odświeżana w pętli)
- 🚨 **Wykrywanie zdarzeń**: nowe połączenie, zamknięcie, **nowy port nasłuchu** (typowy
  ślad backdoora!), zniknięcie nasłuchu
- 🧠 **Ocena zagrożeń 0–10+ pkt** z konkretnymi uzasadnieniami (po polsku)
- 🔔 **Alerty**: dzwonek terminala, `notify-send`, log JSONL, zewnętrzny hook (stdin=JSON)
- ✅ **Whitelisty**: porty, procesy, sieci CIDR — czerwone flagi procesów przechodzą
  zawsze (zaufany proces z `/tmp` nadal alarmuje)
- 📄 **Tryby**: `live` (ekran), `stream` (linie zdarzeń — idealny do journal/systemd),
  `--once` (jeden zrzut), `--json` (maszynowy zrzut)
- 🧩 **Zero zależności** — czysty Python 3 (stdlib) + `ss` z iproute2

## Wymagania

- Linux + Python 3.10+ + `ss` (pakiet **iproute2** — jest w każdej dystrybucji)
- `sudo` — żeby widzieć procesy i nazwy programów **wszystkich** użytkowników
  (bez roota też działa, ale procesy innych pokażą `(?)`)
- Opcjonalnie: `libnotify` (`notify-send`) dla powiadomień desktopowych

## Szybki start (z repozytorium)

```bash
./bin/ssguard                # widok live (bez roota: tylko Twoje procesy)
sudo ./bin/ssguard           # pełny monitoring – tak polecam uruchamiać
```

albo:

```bash
python3 -m ssguard
sudo python3 -m ssguard -i 1          # odświeżanie co 1 s
```

## Instalacja

```bash
make install          # systemowo: /usr/local/bin/ssguard + /etc/ssguard/ssguard.conf
make user-install     # tylko dla użytkownika: ~/.local/bin/ssguard
make service          # jak wyżej + usługa systemd (monitoring cały czas w tle)
make test             # testy jednostkowe
```

ręcznie: `sudo ./install.sh [--user] [--service]`, odinstalowanie: `sudo ./install.sh --uninstall`.

**Usługa systemd** zapisuje zdarzenia do journala (tryb `stream`):

```bash
journalctl -u ssguard -f        # podgląd na żywo
systemctl status ssguard
```

## Jak SSGuard ocenia zagrożenia

| Sytuacja | Punkty |
|---|---|
| Zdalny adres publiczny (Internet) | +2 |
| Połączenie przychodzące z Internetu na nie-whitelistowany port | +2 |
| Podejrzany port zdalny (4444, 31337, 1337, 9001, 6667, …) | +3 |
| Proces uruchomiony z `/tmp`, `/var/tmp`, `/dev/shm` | +4 |
| Podejrzane narzędzie (nc/ncat/socat/xmrig/masscan/…) | +4 |
| Binarka **usunięta z dysku** w trakcie działania (malware!) | +5 |
| Nowy nasłuch na `0.0.0.0`/`::` (nie-whitelistowany) | +3 |
| Gniazdo bez ustalonego procesu (jako root) | +2 |
| Ruch z LAN w trybie `--paranoid` | +1 |

**Poziomy:** `INFO` (1–2), `OSTRZEŻENIE` (3–5), `KRYTYCZNY` (6+).
**ALERT** powstaje, gdy wynik ≥ `alert_threshold` (domyślnie 3). Whitespace whitelist
czyści część sieciową, ale **nigdy** nie ukrywa czerwonych flag procesu.

## Opcje CLI

```
-i, --interval SEK        odstęp odpytywania (domyślnie 2)
-m, --mode live|stream    tryb wyświetlania (live; stream gdy brak terminala)
    --once                pojedynczy zrzut i wyjście
    --json                pojedynczy zrzut jako JSON
-t, --alert-threshold N   próg ALERT (domyślnie 3)
    --paranoid            alarmuj też ruch z sieci lokalnych
    --whitelist-port 22,2049        porty lokalne bez alarmów
    --whitelist-process firefox,sshd  zaufane procesy
    --whitelist-cidr 192.168.0.0/16 zaufane sieci zdalne
-c, --config PLIK         plik INI (inaczej: ./ → ~/.config/ssguard/ → /etc/ssguard/)
    --log-file PLIK / --no-log      log JSONL zdarzeń
    --no-notify / --no-color        wyłącz powiadomienia / kolory
```

Przykłady:

```bash
sudo ssguard -i 1 -t 2                       # czuły: alarmuj od 2 pkt
sudo ssguard --whitelist-port 22,2049,5432   # moje usługi bez alarmów
ssguard --once                               # ładniejszy odpowiednik ss -tunap
ssguard --json | jq '.[] | select(.score>2)' # filtruj groźne gniazda w skryptach
```

## Konfiguracja (INI)

Skopiuj `config/ssguard.conf.example` do `~/.config/ssguard/ssguard.conf`
lub `/etc/ssguard/ssguard.conf` i dostosuj sekcje: `[watch]`, `[whitelist]`,
`[rules]`, `[alerts]`. Wszystko opisane komentarzami w pliku.

## Log i hook

Każde zdarzenie trafia do logu JSONL (domyślnie `~/.local/state/ssguard/events.jsonl`):

```json
{"kind":"ALERT","level":"CRITICAL","score":8,"proto":"tcp","laddr":"127.0.0.1","lport":8099,
 "raddr":"127.0.0.1","rport":43520,"direction":"in","process":"xmrig(12)",
 "reasons":["proces działa z katalogu tymczasowego (/tmp/xmrig, pid 12)"],
 "ts_iso":"2026-11-02T16:03:22+0100"}
```

W `[alerts]` możesz ustawić `hook = /ścieżka/skrypt` — przy każdym ALERT dostaje
on JSON zdarzenia na stdin, np. do wysyłki na Telegram/serwer logów:

```bash
#!/usr/bin/env bash
read -r event
echo "$event" | jq -r '.reasons[]' | curl -s -d "text=SSGuard: $event" https://twoj-webhook/…
```

## FAQ

**Czemu sudo?** `ss -p` pokazuje procesy tylko własnego użytkownika. Z sudo widzisz
procesy wszystkich — bez tego intruz z konta innego usera wyglądałby na `(?)`.

**Fałszywe alarmy?** Podnieś `alert_threshold`, dopisz swoje usługi/procesy do
whitelisty (`--whitelist-port 22` lub plik konfiguracyjny). Zaufany proces, który
nagle działa z `/tmp`, **nadal** alarmuje — tak ma być.

**Ile zasobów zużywa?** Jedno wywołanie `ss` na interwał (≈ kilka ms) — poniżej 1% CPU.

**Nie mam opcji `--json` w ss?** To nie problem — SSGuard parsuje zwykłe wyjście
tekstowe i działa z każdą wersją iproute2.

## Struktura projektu

```
ssguard/         moduły: snapshot (parsowanie ss), classify (reguły), watcher (pętla),
                 events, alerts (notify/log/hook), ui (live/stream), cli, config
bin/ssguard      launcher (repo + instalacja systemowa)
config/          przykładowa konfiguracja
packaging/       jednostka systemd
tests/           testy jednostkowe (python3 -m unittest discover -s tests)
install.sh       instalacja: system / --user / --service / --uninstall
Makefile         make install | user-install | service | test | clean
```

## Licencja

MIT — szczegóły w [LICENSE](LICENSE).

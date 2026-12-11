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
- 🎓 **Tryb nauki** (`--learn`): SSGuard zapamiętuje normalny ruch Twojej maszyny
  i potem alarmuje głównie o **nowościach** — dużo mniej fałszywych alarmów
- 🧾 **Plik stanu JSON** (`/run/ssguard/state.json`) dla widżetów, np. paska Omarchy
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

**Usługa systemd** zapisuje zdarzenia do journala (tryb `stream`). Działa jako root,
ale z utwardzeniem: tylko potrzebne uprawnienia (`CAP_SYS_PTRACE`,
`CAP_DAC_READ_SEARCH`, `CAP_SETUID/GID`), system plików tylko do odczytu poza
własnymi katalogami (`/run/ssguard`, `/var/lib/ssguard`, `/var/log/ssguard`):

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
| Proces uruchomiony **z pamięci** (`memfd:`, malware bez pliku) | +6 |
| Binarka podmieniona przez **aktualizację pakietu** (np. po `pacman -Syu`) | 0 (tylko informacja) |
| Nowy nasłuch na `0.0.0.0`/`::` (nie-whitelistowany) | +3 |
| Gniazdo bez ustalonego procesu (jako root) | +2 |
| Ruch z LAN w trybie `--paranoid` | +1 |

**Poziomy:** `INFO` (1–2), `OSTRZEŻENIE` (3–5), `KRYTYCZNY` (6+).
**ALERT** powstaje, gdy wynik ≥ `alert_threshold` (domyślnie 3). Whitelista i baza
wiedzy czyszczą część sieciową, ale **nigdy** nie ukrywają czerwonych flag procesu.

Podejrzane narzędzia rozpoznawane są po nazwie procesu **i** po pliku wykonywalnym —
zmiana nazwy procesu (`xmrig` udający `kworker`) nic nie da. Z tego samego powodu
wpis whitelisty `firefox` pasuje tylko do procesu, którego plik też nazywa się
`firefox` (można też podać pełną ścieżkę, np. `/usr/lib/firefox/firefox`).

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
    --learn               tryb nauki: dopisuj normalny ruch do bazy wiedzy
    --no-baseline         ignoruj bazę wiedzy
    --baseline-file PLIK  plik bazy wiedzy
    --state-file PLIK / --no-state  plik stanu JSON dla widżetów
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

## Tryb nauki (baza wiedzy)

Każda maszyna ma swój „normalny” ruch: przeglądarka do 443, komunikator do 5222,
Twoje usługi nasłuchujące. Zamiast whitelistować to ręcznie, niech SSGuard się nauczy:

```bash
sudo ssguard --learn            # zostaw na kilka godzin – najlepiej na dobę normalnej pracy
```

Zapamiętywany jest wzorzec **proces | kierunek | protokół | port usługi** (bez adresu
zdalnego, bo CDN-y go ciągle zmieniają), np. `firefox|out|tcp|443`. Nigdy nie trafiają
tam gniazda z czerwonymi flagami ani bez ustalonego procesu. Potem znane wzorce
(oznaczone `≈`) nie podbijają wyniku, a znany nasłuch po restarcie usługi nie
alarmuje jako „nowy”. Zostają alarmy o tym, czego jeszcze nie było.

Baza: `/var/lib/ssguard/baseline.json` (root) lub `~/.local/state/ssguard/baseline.json`.
Zacząć od nowa = usunąć plik. Pominąć jednorazowo: `--no-baseline`.

## Plik stanu dla widżetów

W trakcie działania SSGuard co cykl zapisuje (atomowo) `state.json`: statystyki,
najgorszy poziom, 50 najgroźniejszych gniazd i 20 ostatnich zdarzeń. Usługa pisze do
`/run/ssguard/state.json` (czytelny dla użytkowników), zwykły użytkownik do
`$XDG_RUNTIME_DIR/ssguard/state.json`. Z tego pliku korzystają widżety paska.

> Pola tekstowe (np. nazwa procesu) pochodzą od obserwowanych programów, czyli
> potencjalnie od intruza — wyświetlaj je jako zwykły tekst, nigdy jako HTML/markup.

## Log i hook

Każde zdarzenie trafia do logu JSONL (domyślnie `~/.local/state/ssguard/events.jsonl`,
jako root `/var/log/ssguard/events.jsonl`). Log jest rotowany po `log_max_mb`
(domyślnie 10 MB), zostaje `log_keep` starych plików:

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

Jako root (sudo albo usługa) SSGuard czyta **tylko** `/etc/ssguard/ssguard.conf`,
a ten plik i hook muszą należeć do roota i nie być zapisywalne przez innych. Inaczej
każdy, kto może pisać do katalogu, w którym uruchomiłeś `sudo ssguard`, mógłby
podrzucić `ssguard.conf` z hookiem wykonywanym jako root.

## FAQ

**Czemu sudo?** `ss -p` pokazuje procesy tylko własnego użytkownika. Z sudo widzisz
procesy wszystkich — bez tego intruz z konta innego usera wyglądałby na `(?)`.

**Powiadomienia z usługi systemd?** Usługa działa jako root, ale powiadomienie
wysyła jako zalogowany użytkownik na jego sesję (DBus z `/run/user/<uid>/bus`),
więc dymki pojawiają się na pulpicie. Pokazywane są od `notify_threshold` pkt.

**KRYTYCZNY po aktualizacji systemu?** Już nie: binarka podmieniona przez menedżer
pakietów to tylko informacja („uruchom program ponownie”). Alarm zostaje, gdy pliku
naprawdę nie ma na dysku albo proces działa z `memfd:`.

**Fałszywe alarmy?** Najpierw tryb nauki (`--learn`). Poza tym podnieś `alert_threshold`, dopisz swoje usługi/procesy do
whitelisty (`--whitelist-port 22` lub plik konfiguracyjny). Zaufany proces, który
nagle działa z `/tmp`, **nadal** alarmuje — tak ma być.

**Ile zasobów zużywa?** Jedno wywołanie `ss` na interwał (≈ kilka ms) — poniżej 1% CPU.

**Nie mam opcji `--json` w ss?** To nie problem — SSGuard parsuje zwykłe wyjście
tekstowe i działa z każdą wersją iproute2.

## Struktura projektu

```
ssguard/         moduły: snapshot (parsowanie ss), classify (reguły), watcher (pętla,
                 state.json), baseline (tryb nauki), events, alerts (notify/log/hook),
                 ui (live/stream), cli, config
bin/ssguard      launcher (repo + instalacja systemowa)
config/          przykładowa konfiguracja
packaging/       jednostka systemd
tests/           testy jednostkowe (python3 -m unittest discover -s tests)
install.sh       instalacja: system / --user / --service / --uninstall
Makefile         make install | user-install | service | test | clean
```

## Licencja

MIT — szczegóły w [LICENSE](LICENSE).

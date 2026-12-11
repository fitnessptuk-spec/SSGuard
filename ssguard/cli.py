"""Interfejs wiersza poleceń SSGuard."""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import shutil
import sys

from . import __version__
from .baseline import Baseline
from .config import load_config
from .snapshot import run_snapshot
from .ui import UI
from .watcher import Watcher, build_view, public_row

EXAMPLES = """\
przykłady:
  sudo ssguard                          pełny monitoring (procesy wszystkich użytkowników)
  ssguard -i 1                          odświeżanie co 1 s
  ssguard --once                        pojedynczy zrzut (jak ss -tunap, ale czytelniej)
  ssguard --json                        jeden zrzut w formacie JSON (do skryptów)
  ssguard --mode stream                 zdarzenia linia po linii (dla journal/systemd)
  sudo ssguard -t 1 --paranoid          czuły tryb: alarmuj także ruch z LAN-u
  sudo ssguard --whitelist-port 22,2049 port 22 i 2049 bez alarmów przychodzących
  sudo ssguard --learn                  tryb nauki: zapamiętaj normalny ruch (np. przez dobę)
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ssguard",
        description=("SSGuard – żywy monitor połączeń sieciowych (ss -tunap w czasie "
                     "rzeczywistym) z wykrywaniem intruzów."),
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"SSGuard {__version__}")
    p.add_argument("-i", "--interval", type=float,
                   help="odstęp odpytywania w sekundach (domyślnie 2)")
    p.add_argument("-m", "--mode", choices=["live", "stream"],
                   help="tryb wyświetlania (domyślnie live; stream gdy brak terminala)")
    p.add_argument("--once", action="store_true",
                   help="pojedynczy zrzut tabeli i wyjście")
    p.add_argument("--json", action="store_true",
                   help="pojedynczy zrzut jako JSON i wyjście")
    p.add_argument("-c", "--config", help="ścieżka pliku konfiguracyjnego INI")
    p.add_argument("-t", "--alert-threshold", type=int,
                   help="minimalny wynik zagrożenia dla ALERT (domyślnie 3)")
    p.add_argument("--paranoid", action="store_true",
                   help="alarmuj także ruch z sieci lokalnych (LAN)")
    p.add_argument("--whitelist-port", action="append", metavar="PORTY",
                   help="lokalne porty bez alarmów, np. 22,2049")
    p.add_argument("--whitelist-process", action="append", metavar="NAZWY",
                   help="zaufane procesy, np. firefox,sshd")
    p.add_argument("--whitelist-cidr", action="append", metavar="SIECI",
                   help="zaufane sieci zdalne, np. 192.168.0.0/16")
    p.add_argument("--learn", action="store_true",
                   help="tryb nauki: dopisuj normalny ruch do bazy wiedzy")
    p.add_argument("--no-baseline", action="store_true",
                   help="ignoruj bazę wiedzy (oceniaj wszystko od zera)")
    p.add_argument("--baseline-file", help="plik bazy wiedzy (nadpisuje konfigurację)")
    p.add_argument("--state-file", help="plik stanu JSON dla widżetów (nadpisuje konfigurację)")
    p.add_argument("--no-state", action="store_true", help="nie zapisuj pliku stanu")
    p.add_argument("--log-file", help="plik loga JSONL (nadpisuje konfigurację)")
    p.add_argument("--no-log", action="store_true", help="wyłącz logowanie do pliku")
    p.add_argument("--no-notify", action="store_true", help="wyłącz powiadomienia desktopowe")
    p.add_argument("--no-color", action="store_true", help="wyłącz kolory ANSI")
    return p


def _apply_overrides(cfg, args) -> None:
    if args.interval is not None:
        cfg.interval = max(0.5, args.interval)
    if args.alert_threshold is not None:
        cfg.alert_threshold = max(0, args.alert_threshold)
    if args.paranoid:
        cfg.paranoid = True
    if args.no_notify:
        cfg.notify = False
    if args.learn:
        cfg.learn = True
    if args.no_baseline:
        cfg.use_baseline = False
    if args.baseline_file:
        cfg.baseline_file = args.baseline_file
    for spec in args.whitelist_port or []:
        cfg.whitelist_ports |= {int(x) for x in spec.split(",") if x.strip().isdigit()}
    for spec in args.whitelist_process or []:
        cfg.whitelist_processes |= {x.strip().lower() for x in spec.split(",") if x.strip()}
    for spec in args.whitelist_cidr or []:
        for c in spec.split(","):
            c = c.strip()
            if not c:
                continue
            try:
                cfg.whitelist_cidrs.append(ipaddress.ip_network(c, strict=False))
            except ValueError:
                print(f"[!] SSGuard: pomijam złą sieć CIDR: {c}", file=sys.stderr)


def cmd_snapshot(cfg, color: bool, as_json: bool) -> int:
    if cfg.use_baseline:
        bl = Baseline(cfg.baseline_file)
        bl.load()
        cfg.baseline = bl.sigs
    socks = run_snapshot()
    rows, _, _, _, _ = build_view(socks, cfg)
    if as_json:
        out = [public_row(r) for r in rows]
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    size = shutil.get_terminal_size((120, 30))
    stats = {
        "conns": sum(1 for r in rows if r["dir"] != "listen"),
        "listeners": sum(1 for r in rows if r["dir"] == "listen"),
        "inbound": sum(1 for r in rows if r["dir"] == "in"),
        "alerts": 0,
    }
    ui = UI(color=color)
    print(ui.render_live(rows, [], stats, size.columns, cfg.interval,
                         os.geteuid() == 0, footer=False))
    return 0


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    cfg = load_config(args.config)
    _apply_overrides(cfg, args)

    color = sys.stdout.isatty() and not args.no_color
    log_file = "" if args.no_log else (args.log_file or cfg.log_file)
    state_file = "" if args.no_state else (args.state_file or cfg.state_file)

    if args.json or args.once:
        return cmd_snapshot(cfg, color=color, as_json=args.json)
    mode = args.mode or ("live" if sys.stdout.isatty() else "stream")
    return Watcher(cfg, mode=mode, color=color, log_file=log_file,
                   state_file=state_file).run()

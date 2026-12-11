"""Wczytywanie konfiguracji SSGuard (format INI).

Kolejność szukania:
  * zwykły użytkownik: --config > ./ssguard.conf >
    $XDG_CONFIG_HOME/ssguard/ssguard.conf > /etc/ssguard/ssguard.conf
  * root: --config > /etc/ssguard/ssguard.conf

Jako root plik konfiguracyjny (i hook) musi należeć do roota i nie może być
zapisywalny przez grupę/innych – inaczej każdy, kto może pisać do katalogu,
w którym uruchomiono `sudo ssguard`, mógłby podrzucić hook wykonywany jako root.
"""
from __future__ import annotations

import configparser
import ipaddress
import os
import stat
import sys
from dataclasses import dataclass, field
from pathlib import Path


def _is_root() -> bool:
    return os.geteuid() == 0


def default_log_file() -> str:
    return "/var/log/ssguard/events.jsonl" if _is_root() else "~/.local/state/ssguard/events.jsonl"


def default_state_file() -> str:
    if _is_root():
        return "/run/ssguard/state.json"
    runtime = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    return f"{runtime}/ssguard/state.json"


def default_baseline_file() -> str:
    return "/var/lib/ssguard/baseline.json" if _is_root() else "~/.local/state/ssguard/baseline.json"


@dataclass
class Config:
    interval: float = 2.0
    alert_threshold: int = 3
    whitelist_ports: set = field(default_factory=set)
    whitelist_cidrs: list = field(default_factory=list)
    whitelist_processes: set = field(default_factory=set)
    paranoid: bool = False
    terminal_bell: bool = True
    notify: bool = True
    notify_threshold: int = 4
    notify_cooldown: int = 120
    log_file: str = field(default_factory=default_log_file)
    log_max_mb: float = 10.0
    log_keep: int = 3
    state_file: str = field(default_factory=default_state_file)
    baseline_file: str = field(default_factory=default_baseline_file)
    use_baseline: bool = True
    learn: bool = False
    baseline: set = field(default_factory=set)   # wypełniane w trakcie działania
    hook: str = ""


def _split(raw: str):
    return [x.strip() for x in (raw or "").replace(";", ",").split(",") if x.strip()]


def _truthy(raw: str, default: bool) -> bool:
    v = (raw or "").strip().lower()
    if not v:
        return default
    return v in ("1", "true", "yes", "on")


def _candidates(explicit):
    if explicit:
        return [Path(explicit).expanduser()]
    system = Path("/etc/ssguard/ssguard.conf")
    if _is_root():
        # bez ./ssguard.conf i bez $XDG_CONFIG_HOME – oba może kontrolować zwykły user
        return [system]
    xdg = os.environ.get("XDG_CONFIG_HOME")
    return [
        Path.cwd() / "ssguard.conf",
        (Path(xdg) / "ssguard" / "ssguard.conf") if xdg
        else (Path.home() / ".config" / "ssguard" / "ssguard.conf"),
        system,
    ]


def unsafe_for_root(path: Path) -> str | None:
    """Zwraca powód, dla którego plik NIE nadaje się do użycia przez roota (albo None).

    Sprawdza sam plik i wszystkie katalogi nad nim: właściciel root, brak zapisu
    dla grupy/innych (katalog z bitem sticky, np. /tmp, też odpada – plik w nim
    i tak musiałby należeć do roota, ale nie ufamy temu).
    """
    try:
        p = Path(path).resolve(strict=True)
    except (OSError, RuntimeError):
        return "plik nie istnieje"
    for node in [p, *p.parents]:
        try:
            st = node.stat()
        except OSError as e:
            return f"nie mogę sprawdzić {node}: {e}"
        if st.st_uid != 0:
            return f"{node} nie należy do roota"
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return f"{node} jest zapisywalny przez grupę/innych"
    return None


def load_config(explicit=None) -> Config:
    cfg = Config()
    cp = configparser.ConfigParser()
    used = None
    for cand in _candidates(explicit):
        try:
            if not cand.is_file():
                continue
        except OSError:
            continue
        if _is_root():
            why = unsafe_for_root(cand)
            if why:
                print(f"[!] SSGuard: ignoruję konfigurację {cand} – {why} "
                      f"(jako root czytam tylko pliki roota bez zapisu dla innych)",
                      file=sys.stderr)
                continue
        try:
            cp.read(cand, encoding="utf-8")
        except (OSError, configparser.Error) as e:
            print(f"[!] SSGuard: błąd w konfiguracji {cand}: {e}", file=sys.stderr)
            continue
        used = cand
        break
    if used:
        print(f"[i] SSGuard: konfiguracja z {used}", file=sys.stderr)

    def sec(name):
        return cp[name] if cp.has_section(name) else {}

    def num(section, key, cast, current):
        try:
            return cast(section.get(key, current))
        except (TypeError, ValueError):
            return current

    w = sec("watch")
    cfg.interval = max(0.5, num(w, "interval", float, cfg.interval))
    cfg.alert_threshold = num(w, "alert_threshold", int, cfg.alert_threshold)
    cfg.state_file = (w.get("state_file", cfg.state_file) or "").strip()

    wl = sec("whitelist")
    cfg.whitelist_ports = {int(x) for x in _split(wl.get("ports", "")) if x.isdigit()}
    for c in _split(wl.get("remote_cidrs", "")):
        try:
            cfg.whitelist_cidrs.append(ipaddress.ip_network(c, strict=False))
        except ValueError:
            print(f"[!] SSGuard: pomijam złą sieć w konfiguracji: {c}", file=sys.stderr)
    cfg.whitelist_processes = {x.lower() for x in _split(wl.get("processes", ""))}

    r = sec("rules")
    cfg.paranoid = _truthy(r.get("paranoid"), cfg.paranoid)

    b = sec("baseline")
    cfg.use_baseline = _truthy(b.get("enabled"), cfg.use_baseline)
    cfg.baseline_file = (b.get("file", cfg.baseline_file) or "").strip()

    a = sec("alerts")
    cfg.terminal_bell = _truthy(a.get("terminal_bell"), cfg.terminal_bell)
    cfg.notify = _truthy(a.get("notify"), cfg.notify)
    cfg.notify_threshold = num(a, "notify_threshold", int, cfg.notify_threshold)
    cfg.notify_cooldown = num(a, "notify_cooldown", int, cfg.notify_cooldown)
    cfg.log_file = (a.get("log_file", cfg.log_file) or "").strip()
    cfg.log_max_mb = max(0.0, num(a, "log_max_mb", float, cfg.log_max_mb))
    cfg.log_keep = max(0, num(a, "log_keep", int, cfg.log_keep))
    cfg.hook = (a.get("hook", "") or "").strip()
    return cfg

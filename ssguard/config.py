"""Wczytywanie konfiguracji SSGuard (format INI).

Kolejność szukania: --config > ./ssguard.conf >
$XDG_CONFIG_HOME/ssguard/ssguard.conf > /etc/ssguard/ssguard.conf
"""
from __future__ import annotations

import configparser
import ipaddress
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path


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
    log_file: str = "~/.local/state/ssguard/events.jsonl"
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
    xdg = os.environ.get("XDG_CONFIG_HOME")
    return [
        Path.cwd() / "ssguard.conf",
        (Path(xdg) / "ssguard" / "ssguard.conf") if xdg
        else (Path.home() / ".config" / "ssguard" / "ssguard.conf"),
        Path("/etc/ssguard/ssguard.conf"),
    ]


def load_config(explicit=None) -> Config:
    cfg = Config()
    cp = configparser.ConfigParser()
    used = None
    for cand in _candidates(explicit):
        try:
            if cand.is_file():
                cp.read(cand, encoding="utf-8")
                used = cand
                break
        except OSError:
            continue
    if used:
        print(f"[i] SSGuard: konfiguracja z {used}", file=sys.stderr)

    def sec(name):
        return cp[name] if cp.has_section(name) else {}

    w = sec("watch")
    try:
        cfg.interval = max(0.5, float(w.get("interval", cfg.interval)))
    except (TypeError, ValueError):
        pass
    try:
        cfg.alert_threshold = int(w.get("alert_threshold", cfg.alert_threshold))
    except (TypeError, ValueError):
        pass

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

    a = sec("alerts")
    cfg.terminal_bell = _truthy(a.get("terminal_bell"), cfg.terminal_bell)
    cfg.notify = _truthy(a.get("notify"), cfg.notify)
    try:
        cfg.notify_threshold = int(a.get("notify_threshold", cfg.notify_threshold))
    except (TypeError, ValueError):
        pass
    try:
        cfg.notify_cooldown = int(a.get("notify_cooldown", cfg.notify_cooldown))
    except (TypeError, ValueError):
        pass
    cfg.log_file = (a.get("log_file", cfg.log_file) or "").strip()
    cfg.hook = (a.get("hook", "") or "").strip()
    return cfg

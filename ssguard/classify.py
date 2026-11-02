"""Reguły klasyfikacji: kierunek połączenia i ocena zagrożenia (0-10+ pkt).

Wynik składa się z dwóch części:
  * sieciowej   – co wiemy o adresie/porcie zdalnym i kierunku ruchu,
  * procesowej  – czerwone flagi procesu (te przechodzą przez whitelistę!).

Whitelistacja czyści część sieciową, ale NIGDY nie ukrywa czerwonych flag
procesowych (usunięta binarka / katalog tymczasowy / podejrzane narzędzie).
"""
from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from pathlib import Path

# Porty zdalne często spotykane u C2/backdoorów: port -> opis
SUSPECT_REMOTE_PORTS = {
    4444: "metasploit/meterpreter",
    4443: "alternatywny kanał C2",
    31337: "klasyczny backdoor (back orifice)",
    1337: "typowy port backdoor",
    9001: "backdoor / kanał sterowania",
    6667: "IRC (częste C2 botnetów)",
    12345: "netbus / klasyczny backdoor",
    54321: "backdoor / zdalne sterowanie",
}

# Nazwy procesów typowe dla narzędzi atakującego
SUSPECT_PROCESS_NAMES = {
    "nc", "ncat", "netcat", "nc.openbsd", "nc.traditional", "socat", "cryptcat",
    "xmrig", "minerd", "cpuminer", "kdevtmpfsi", "kinsing", "cryptominer",
    "masscan", "zmap", "hydra",
}

# Uruchamianie czegokolwiek stąd przez proces z gniazdem = wielka czerwona flaga
TEMP_DIRS = ("/tmp", "/var/tmp", "/dev/shm", "/run/user/")

_EPH = None


def ephemeral_range():
    """Zakres portów efemerycznych jądra (heurystyka kierunku połączenia)."""
    global _EPH
    if _EPH is None:
        try:
            lo, hi = Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split()[:2]
            _EPH = (int(lo), int(hi))
        except Exception:
            _EPH = (32768, 60999)
    return _EPH


@dataclass
class Assessment:
    score: int = 0
    reasons: list = field(default_factory=list)
    tags: list = field(default_factory=list)
    whitelisted: bool = False

    @property
    def level(self) -> str:
        if self.score >= 6:
            return "CRITICAL"
        if self.score >= 3:
            return "WARN"
        return "INFO"


def to_ip(addr: str):
    try:
        return ipaddress.ip_address(addr)
    except ValueError:
        return None


def _remote_allowed(ip, cfg) -> bool:
    if ip is None:
        return False
    return any(ip in net for net in cfg.whitelist_cidrs)


def classify_direction(sock, listen_ports: set, listen_keys: set) -> str:
    """'in' / 'out' / 'listen' – na podstawie znanych nasłuchów + zakresu efemerycznego."""
    if sock.is_listener:
        return "listen"
    if sock.lport in listen_ports or (sock.laddr, sock.lport) in listen_keys:
        return "in"
    if sock.rport in listen_ports and (sock.raddr, sock.rport) in listen_keys:
        return "out"
    lo, hi = ephemeral_range()
    l_eph = lo <= sock.lport <= hi
    r_eph = lo <= sock.rport <= hi
    if r_eph and not l_eph:
        return "in"
    if l_eph and not r_eph:
        return "out"
    return "out"


def assess(sock, direction: str, cfg) -> Assessment:
    """Ocena zagrożenia pojedynczego gniazda."""
    a = Assessment()
    net_score = 0
    proc_score = 0
    ip = to_ip(sock.raddr)

    # ---------------- część sieciowa ----------------
    if ip is not None:
        if ip.is_global:
            a.reasons.append("zdalny adres publiczny (Internet)")
            net_score += 2
            if direction == "in" and sock.lport not in cfg.whitelist_ports:
                net_score += 2
                a.reasons.append(f"połączenie przychodzące z Internetu na port {sock.lport}")
            desc = SUSPECT_REMOTE_PORTS.get(sock.rport)
            if desc:
                net_score += 3
                a.reasons.append(f"podejrzany port zdalny {sock.rport} ({desc})")
        elif cfg.paranoid and not ip.is_loopback:
            net_score += 1
            a.reasons.append("ruch z sieci lokalnej/LAN (tryb paranoid)")

    # ---------------- część procesowa ----------------
    for p in sock.processes:
        exe_l = (p.exe or "").lower()
        cwd_l = (p.cwd or "").lower()
        if p.exe_deleted:
            proc_score += 5
            a.reasons.append(
                f"binarka usunięta z dysku w trakcie działania (pid {p.pid}, {p.name}) – typowe dla malware"
            )
        if any(exe_l.startswith(d) or cwd_l.startswith(d) for d in TEMP_DIRS):
            hit = next((d for d in TEMP_DIRS if exe_l.startswith(d)), None)
            shown = p.exe if (p.exe or "").lower().startswith(hit or "\0") else (p.cwd or p.exe)
            proc_score += 4
            a.reasons.append(f"proces działa z katalogu tymczasowego ({shown}, pid {p.pid})")
        if p.name.lower() in SUSPECT_PROCESS_NAMES:
            proc_score += 4
            a.reasons.append(f"podejrzane narzędzie jako proces: {p.name} (pid {p.pid})")

    if not sock.processes and os.geteuid() == 0:
        proc_score += 2
        a.reasons.append("nie udało się ustalić procesu tego gniazda")
    # bez roota brak procesów to norma – tylko podpowiedź w UI

    # ---------------- whitelist (część sieciowa) ----------------
    wl_proc = any((p.name or "").lower() in cfg.whitelist_processes for p in sock.processes)
    if _remote_allowed(ip, cfg) or sock.lport in cfg.whitelist_ports or wl_proc:
        a.whitelisted = True
        net_score = 0
        a.reasons = [
            r for r in a.reasons
            if not r.startswith(("zdalny adres", "połączenie przychodzące",
                                 "podejrzany port", "ruch z sieci"))
        ]
        a.tags.append("zaufane")

    a.score = net_score + proc_score
    return a

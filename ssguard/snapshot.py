"""Pobieranie i parsowanie zrzutu gniazd z `ss -tunap`.

Parser działa na wyjściu tekstowym `ss`, dzięki czemu obsługuje każdą wersję
pakietu iproute2 (wiele buildów nie ma opcji --json).
"""
from __future__ import annotations

import os
import pwd
import re
import subprocess
from dataclasses import dataclass, field
from functools import lru_cache

# users:(("nazwa",pid=123,fd=4)) – wiele procesów po przecinku
_PROC_RE = re.compile(r'\("((?:[^"\\]|\\.)*)",pid=(\d+),fd=\d+')


class SsError(RuntimeError):
    """Błąd uruchomienia/parsowania wyjścia `ss`."""


@dataclass
class Process:
    pid: int
    name: str = ""
    exe: str = ""
    exe_deleted: bool = False
    cwd: str = ""
    uid: int | None = None
    user: str = ""


@dataclass
class Socket:
    proto: str          # "tcp" | "udp"
    state: str          # ESTAB / LISTEN / UNCONN / ...
    laddr: str
    lport: int
    raddr: str
    rport: int
    inode: str = ""
    processes: list = field(default_factory=list)

    @property
    def key(self):
        """Tożsamość połączenia (klucz do różnicowania zrzutów)."""
        return (self.proto, self.laddr, self.lport, self.raddr, self.rport)

    @property
    def is_listener(self) -> bool:
        """Nasłuch/bindowanie: TCP LISTEN oraz UDP UNCONN (peer bez portu)."""
        return self.rport == 0 or self.state in ("LISTEN", "UNCONN")


def _parse_endpoint(tok: str):
    """'192.168.1.20:22' / '[fe80::1%wlan0]:546' / '*:*' -> (addr, port)."""
    tok = tok.strip()
    if tok.startswith("["):
        addr, _, rest = tok[1:].partition("]")
        port_s = rest.lstrip(":")
        addr = addr.split("%", 1)[0]
    else:
        addr, _, port_s = tok.rpartition(":")
        addr = addr.split("%", 1)[0]
    if port_s in ("", "*"):
        return (addr or "*", 0)
    try:
        port = int(port_s)
    except ValueError:
        port = 0
    return (addr or "*", port)


def _extract_processes(rest: str):
    """Wyciąga ('nazwa', pid) z kolumny Process wyjścia ss."""
    found = []
    seen = set()
    for m in _PROC_RE.finditer(rest or ""):
        name, pid = m.group(1), int(m.group(2))
        if pid in seen:
            continue
        seen.add(pid)
        found.append((pid, name))
    return found


def enrich_process(pid: int, name: str) -> Process:
    """Dopełnia dane procesu z /proc (exe, cwd, uid) – działa tylko dla własnych procesów."""
    p = Process(pid=pid, name=name)
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
        if exe.endswith(" (deleted)"):
            p.exe_deleted = True
            exe = exe[: -len(" (deleted)")]
        p.exe = exe
    except OSError:
        pass
    try:
        p.cwd = os.readlink(f"/proc/{pid}/cwd")
    except OSError:
        pass
    try:
        p.uid = os.stat(f"/proc/{pid}").st_uid
    except OSError:
        pass
    if p.uid is not None:
        p.user = _user_name(p.uid)
    return p


@lru_cache(maxsize=256)
def _user_name(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def parse_ss_output(text: str, enrich: bool = True) -> list:
    """Parsuje wyjście `ss -Htunap` do listy obiektów Socket."""
    sockets = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("Netid"):
            continue
        parts = line.split(None, 6)
        if len(parts) < 6:
            continue
        netid, state, _rq, _sq, local_tok, peer_tok = parts[:6]
        rest = parts[6] if len(parts) > 6 else ""

        # starsze wersje ss mogły nie drukować kolumny State dla udp
        if state.isdigit():
            state, local_tok, peer_tok = "UNKNOWN", peer_tok, parts[6] if len(parts) > 6 else "*:*"
            rest = ""
            if len(parts) < 6:
                continue

        proto = netid.rstrip("6").lower()   # tcp6/tcp -> tcp, udp6/udp -> udp
        if proto not in ("tcp", "udp"):
            continue

        laddr, lport = _parse_endpoint(local_tok)
        raddr, rport = _parse_endpoint(peer_tok)
        sock = Socket(
            proto=proto,
            state=str(state).upper(),
            laddr=laddr, lport=lport,
            raddr=raddr, rport=rport,
            inode="",
        )
        for pid, name in _extract_processes(rest):
            sock.processes.append(
                enrich_process(pid, name) if enrich else Process(pid=pid, name=name)
            )
        sockets.append(sock)
    return sockets


def run_snapshot(enrich: bool = True) -> list:
    """Uruchamia `ss -tunap` i zwraca listę obiektów Socket."""
    try:
        proc = subprocess.run(
            ["ss", "-Htunap"],
            capture_output=True, text=True, timeout=15,
        )
    except FileNotFoundError as e:
        raise SsError("nie znaleziono polecenia 'ss' (pakiet iproute2)") from e
    except subprocess.TimeoutExpired as e:
        raise SsError("polecenie 'ss' nie odpowiedziało w ciągu 15 s") from e
    if proc.returncode != 0:
        err = (proc.stderr or "").strip().splitlines()
        raise SsError(f"ss zwrócił kod {proc.returncode}: {err[0][:200] if err else 'nieznany błąd'}")
    return parse_ss_output(proc.stdout, enrich=enrich)

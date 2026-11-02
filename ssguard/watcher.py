"""Pętla monitorująca: różnicowanie kolejnych zrzutów ss → zdarzenia → render."""
from __future__ import annotations

import os
import shutil
import sys
import time

from . import __version__
from .alerts import Alerter
from .classify import assess, classify_direction
from .events import Event
from .snapshot import run_snapshot
from .ui import UI

# stany pomijane przy śledzeniu połączeń (hałas, chwilowe szczątki po zamknięciu)
IGNORED_STATES = {"TIME-WAIT", "CLOSE"}


def _proc_label(sock) -> str:
    if not sock.processes:
        return "(?)"
    p = sock.processes[0]
    label = f"{p.name or '?'}({p.pid})"
    if len(sock.processes) > 1:
        label += f" +{len(sock.processes) - 1}"
    return label


def _row(sock, direction: str, a) -> dict:
    return {
        "proto": sock.proto,
        "laddr": sock.laddr, "lport": sock.lport,
        "raddr": sock.raddr, "rport": sock.rport,
        "local": f"{sock.laddr}:{sock.lport}",
        "peer": f"{sock.raddr}:{sock.rport}" if sock.rport else "*:*",
        "dir": direction,
        "proc": _proc_label(sock),
        "score": a.score,
        "level": a.level,
        "whitelisted": a.whitelisted,
        "reasons": " · ".join(a.reasons),
        "assess": a,
    }


def build_view(socks, cfg):
    """Czyste przekształcenie zrzutu: wiersze tabeli + mapy do różnicowania.

    Zwraca (rows, conn_map, listener_map, listen_keys, listen_ports),
    gdzie conn_map: key -> (Socket, row), listener_map: (laddr, lport) -> (Socket, row).
    """
    listeners = [s for s in socks if s.is_listener]
    conns = [s for s in socks if not s.is_listener and s.state not in IGNORED_STATES]
    listen_keys = {(s.laddr, s.lport) for s in listeners}
    listen_ports = {p for _, p in listen_keys}

    rows, conn_map, listener_map = [], {}, {}
    for s in listeners:
        a = assess(s, "listen", cfg)
        row = _row(s, "listen", a)
        rows.append(row)
        listener_map[(s.laddr, s.lport)] = (s, row)
    for s in conns:
        d = classify_direction(s, listen_ports, listen_keys)
        a = assess(s, d, cfg)
        row = _row(s, d, a)
        rows.append(row)
        conn_map[s.key] = (s, row)

    order = {"in": 0, "listen": 1, "out": 2}
    rows.sort(key=lambda r: (-r["score"], order.get(r["dir"], 3), r["lport"]))
    return rows, conn_map, listener_map, listen_keys, listen_ports


class Watcher:
    def __init__(self, cfg, mode="live", color=True, log_file=None):
        self.cfg = cfg
        self.mode = mode
        self.ui = UI(color=color)
        self.alerter = Alerter(cfg, log_file)
        self.session_alerts = 0
        self.recent = []
        self.ss_error = None
        self.prev_conns = {}
        self.prev_listens = {}
        self.is_root = os.geteuid() == 0

    @staticmethod
    def _alerting(cfg, a) -> bool:
        return 0 < a.score >= cfg.alert_threshold

    def _event(self, sock, row, kind) -> Event:
        a = row["assess"]
        level = "INFO" if kind in ("CLOSED", "LISTEN_CLOSED") else a.level
        return Event(
            ts=time.time(), kind=kind, level=level, score=a.score,
            proto=sock.proto, state=sock.state,
            laddr=sock.laddr, lport=sock.lport,
            raddr=sock.raddr, rport=sock.rport,
            direction=row["dir"], process=row["proc"],
            reasons=list(a.reasons), tags=list(a.tags),
        )

    def _diff(self, conn_map, listener_map) -> list:
        """Porównuje aktualny zrzut z poprzednim i zwraca listę zdarzeń."""
        cfg = self.cfg
        events = []

        # połączenia: nowe / ze wzrostem zagrożenia
        for k, (s, row) in conn_map.items():
            a = row["assess"]
            if k not in self.prev_conns:
                kind = "ALERT" if self._alerting(cfg, a) else "NEW"
                events.append(self._event(s, row, kind))
            else:
                old = self.prev_conns[k][1]["assess"]
                if a.score > old.score and self._alerting(cfg, a):
                    events.append(self._event(s, row, "ALERT"))
        # połączenia: zamknięte
        for k, (s, row) in self.prev_conns.items():
            if k not in conn_map:
                events.append(self._event(s, row, "CLOSED"))

        # nasłuchy: nowe (ważny sygnał – możliwy backdoor)
        for lk, (s, row) in listener_map.items():
            if lk not in self.prev_listens:
                a = row["assess"]
                if s.lport not in cfg.whitelist_ports:
                    if s.laddr in ("0.0.0.0", "::", "*"):
                        a.score += 3
                        a.reasons.insert(0, f"nowy nasłuch na dowolnym adresie (port {s.lport})")
                    else:
                        a.score += 1
                        a.reasons.insert(0, f"nowy nasłuch (port {s.lport})")
                kind = "ALERT" if self._alerting(cfg, a) else "NEW_LISTEN"
                events.append(self._event(s, row, kind))
        # nasłuchy: zniknięte
        for lk, (s, row) in self.prev_listens.items():
            if lk not in listener_map:
                events.append(self._event(s, row, "LISTEN_CLOSED"))
        return events

    def _render(self, rows) -> None:
        stats = {
            "conns": sum(1 for r in rows if r["dir"] != "listen"),
            "listeners": sum(1 for r in rows if r["dir"] == "listen"),
            "inbound": sum(1 for r in rows if r["dir"] == "in"),
            "alerts": self.session_alerts,
        }
        width = shutil.get_terminal_size((120, 30)).columns
        frame = self.ui.render_live(rows, self.recent, stats, width, self.cfg.interval,
                                    self.is_root, header_error=self.ss_error)
        sys.stdout.write("\x1b[H\x1b[2J" + frame + "\n")
        sys.stdout.flush()

    def run(self) -> int:
        cfg = self.cfg
        try:
            socks = run_snapshot()
        except Exception as e:
            print(f"[!] SSGuard: {e}", file=sys.stderr)
            return 1

        rows, conn_map, listener_map, _, _ = build_view(socks, cfg)
        self.prev_conns = conn_map
        self.prev_listens = listener_map

        if self.mode == "live":
            sys.stdout.write("\x1b[?1049h\x1b[?25l")
            sys.stdout.flush()
        else:
            print(f"SSGuard {__version__} ▏ tryb: stream ▏ interwał: {cfg.interval:g}s "
                  f"▏ log: {self.alerter.log_file or 'wyłączony'}")
            if not self.is_root:
                print("ℹ  podpowiedź: uruchom przez sudo, aby widzieć procesy innych użytkowników")
            print("Obserwuję połączenia… (Ctrl+C kończy)", flush=True)

        try:
            while True:
                try:
                    socks = run_snapshot()
                    self.ss_error = None
                except Exception as e:
                    self.ss_error = str(e)
                    if self.mode == "stream":
                        print(self.ui.c(f"[!] {e}", "33"), flush=True)
                    time.sleep(max(cfg.interval, 1.0))
                    continue

                rows, conn_map, listener_map, _, _ = build_view(socks, cfg)
                events = self._diff(conn_map, listener_map)
                self.prev_conns = conn_map
                self.prev_listens = listener_map

                for ev in events:
                    self.alerter.emit(ev)
                    if ev.kind == "ALERT":
                        self.session_alerts += 1
                    if ev.kind in ("ALERT", "NEW_LISTEN", "CLOSED", "LISTEN_CLOSED"):
                        self.recent.append(ev)
                self.recent = self.recent[-10:]

                if self.mode == "live":
                    self._render(rows)
                else:
                    for ev in events:
                        print(self.ui.stream_line(ev), flush=True)

                time.sleep(cfg.interval)
        except KeyboardInterrupt:
            pass
        finally:
            if self.mode == "live":
                sys.stdout.write("\x1b[?25h\x1b[?1049l")
                sys.stdout.flush()
            self.alerter.close()
            print(f"\nSSGuard zatrzymany ▏ alarmy w tej sesji: {self.session_alerts}")
        return 0

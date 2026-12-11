"""Pętla monitorująca: różnicowanie kolejnych zrzutów ss → zdarzenia → render."""
from __future__ import annotations

import json
import os
import shutil
import signal
import sys
import time
from pathlib import Path

from . import __version__
from .alerts import Alerter
from .baseline import Baseline
from .classify import assess, classify_direction, level_for, signature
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
        "known": a.known,
        "sig": signature(sock, direction),
        "assess": a,
    }


def bump(row, points: int, reason: str) -> None:
    """Dolicza punkty do wiersza i jego oceny (np. za nowy nasłuch)."""
    a = row["assess"]
    a.score += points
    a.reasons.insert(0, reason)
    row["score"] = a.score
    row["level"] = level_for(a.score)
    row["reasons"] = " · ".join(a.reasons)


_DIR_ORDER = {"in": 0, "listen": 1, "out": 2}


def sort_rows(rows) -> None:
    rows.sort(key=lambda r: (-r["score"], _DIR_ORDER.get(r["dir"], 3), r["lport"]))


def public_row(r) -> dict:
    """Wiersz bez obiektów wewnętrznych – do JSON (--json, state.json)."""
    return {k: v for k, v in r.items() if k != "assess"}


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

    sort_rows(rows)
    return rows, conn_map, listener_map, listen_keys, listen_ports


class Watcher:
    def __init__(self, cfg, mode="live", color=True, log_file=None, state_file=None):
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
        self.started = time.time()
        self.state_file = state_file if state_file is not None else cfg.state_file
        self._state_broken = False
        self.baseline = Baseline(cfg.baseline_file) if (cfg.use_baseline or cfg.learn) else None
        if self.baseline is not None:
            self.baseline.load()
            cfg.baseline = self.baseline.sigs

    @staticmethod
    def _alerting(cfg, a) -> bool:
        return a.score > 0 and a.score >= cfg.alert_threshold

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
                if s.lport not in cfg.whitelist_ports and not a.known:
                    if s.laddr in ("0.0.0.0", "::", "*"):
                        bump(row, 3, f"nowy nasłuch na dowolnym adresie (port {s.lport})")
                    else:
                        bump(row, 1, f"nowy nasłuch (port {s.lport})")
                kind = "ALERT" if self._alerting(cfg, a) else "NEW_LISTEN"
                events.append(self._event(s, row, kind))
        # nasłuchy: zniknięte
        for lk, (s, row) in self.prev_listens.items():
            if lk not in listener_map:
                events.append(self._event(s, row, "LISTEN_CLOSED"))
        return events

    def _stats(self, rows) -> dict:
        return {
            "conns": sum(1 for r in rows if r["dir"] != "listen"),
            "listeners": sum(1 for r in rows if r["dir"] == "listen"),
            "inbound": sum(1 for r in rows if r["dir"] == "in"),
            "alerts": self.session_alerts,
        }

    def _learn(self, rows) -> None:
        """Tryb nauki: zapamiętaj sygnatury gniazd bez czerwonych flag procesu."""
        if not (self.cfg.learn and self.baseline is not None):
            return
        for r in rows:
            a = r["assess"]
            if a.proc_score == 0 and not r["sig"].startswith("?|"):
                self.baseline.add(r["sig"])
        self.baseline.save_if_due()

    def build_state(self, rows) -> dict:
        """Stan dla innych programów (np. widżetu paska) – tylko dane, bez obiektów."""
        worst = max((r["score"] for r in rows), default=0)
        return {
            "schema": 1,
            "version": __version__,
            "ts": time.time(),
            "started": self.started,
            "interval": self.cfg.interval,
            "is_root": self.is_root,
            "learning": bool(self.cfg.learn),
            "baseline_size": len(self.baseline.sigs) if self.baseline else 0,
            "error": self.ss_error,
            "stats": self._stats(rows),
            "worst_score": worst,
            "worst_level": level_for(worst),
            "rows": [public_row(r) for r in rows[:50]],
            "recent": [ev.to_dict() for ev in self.recent[-20:]],
        }

    def _write_state(self, rows) -> None:
        if not self.state_file or self._state_broken:
            return
        path = Path(self.state_file).expanduser()
        tmp = path.with_name(path.name + ".tmp")
        try:
            path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            data = json.dumps(self.build_state(rows), ensure_ascii=False)
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(data)
            os.chmod(tmp, 0o644)
            os.replace(tmp, path)
        except OSError as e:
            self._state_broken = True
            print(f"[!] SSGuard: nie mogę zapisać stanu {path}: {e}", file=sys.stderr)

    def _render(self, rows) -> None:
        stats = self._stats(rows)
        width = shutil.get_terminal_size((120, 30)).columns
        frame = self.ui.render_live(rows, self.recent, stats, width, self.cfg.interval,
                                    self.is_root, header_error=self.ss_error,
                                    learning=self.cfg.learn)
        sys.stdout.write("\x1b[H\x1b[2J" + frame + "\n")
        sys.stdout.flush()

    def run(self) -> int:
        cfg = self.cfg

        def _stop(signum, _frame):
            raise KeyboardInterrupt   # to samo sprzątanie co Ctrl+C
        for sig in (signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, _stop)
        try:
            socks = run_snapshot()
        except Exception as e:
            print(f"[!] SSGuard: {e}", file=sys.stderr)
            return 1

        rows, conn_map, listener_map, _, _ = build_view(socks, cfg)
        self.prev_conns = conn_map
        self.prev_listens = listener_map
        self._learn(rows)
        self._write_state(rows)

        if self.mode == "live":
            sys.stdout.write("\x1b[?1049h\x1b[?25l")
            sys.stdout.flush()
        else:
            print(f"SSGuard {__version__} ▏ tryb: stream ▏ interwał: {cfg.interval:g}s "
                  f"▏ log: {self.alerter.log_file or 'wyłączony'}")
            if not self.is_root:
                print("ℹ  podpowiedź: uruchom przez sudo, aby widzieć procesy innych użytkowników")
            if cfg.learn:
                print(f"🎓 tryb nauki: zapamiętuję normalny ruch w {self.baseline.path}")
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
                sort_rows(rows)   # _diff mógł doliczyć punkty (nowy nasłuch)
                self.prev_conns = conn_map
                self.prev_listens = listener_map
                self._learn(rows)

                for ev in events:
                    self.alerter.emit(ev)
                    if ev.kind == "ALERT":
                        self.session_alerts += 1
                    if ev.kind in ("ALERT", "NEW_LISTEN", "CLOSED", "LISTEN_CLOSED"):
                        self.recent.append(ev)
                self.recent = self.recent[-20:]
                self._write_state(rows)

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
            if self.baseline is not None and cfg.learn:
                self.baseline.save()
                print(f"\n🎓 baza wiedzy: {len(self.baseline.sigs)} znanych wzorców → {self.baseline.path}")
            print(f"\nSSGuard zatrzymany ▏ alarmy w tej sesji: {self.session_alerts}")
        return 0

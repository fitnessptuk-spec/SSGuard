"""Kanały alertów: dzwonek terminala, powiadomienia desktopowe, log JSONL, hook."""
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path


class Alerter:
    def __init__(self, cfg, log_file=None):
        self.cfg = cfg
        self.log_file = log_file if log_file is not None else cfg.log_file
        self._fh = None
        self._log_broken = False
        self._last_by_key = {}
        self._last_global = 0.0

    # ---------- log JSONL ----------
    def _log(self, ev) -> None:
        if not self.log_file or self._log_broken:
            return
        if self._fh is None:
            try:
                path = Path(self.log_file).expanduser()
                path.parent.mkdir(parents=True, exist_ok=True)
                self._fh = path.open("a", encoding="utf-8")
            except OSError as e:
                self._log_broken = True
                print(f"[!] SSGuard: nie mogę pisać loga {self.log_file}: {e}", file=sys.stderr)
                return
        try:
            self._fh.write(json.dumps(ev.to_dict(), ensure_ascii=False) + "\n")
            self._fh.flush()
        except OSError:
            self._log_broken = True

    # ---------- notify-send ----------
    def _notify(self, ev) -> None:
        if not self.cfg.notify:
            return
        now = time.monotonic()
        key = (ev.kind, ev.raddr, ev.rport, ev.lport)
        if now - self._last_by_key.get(key, 0.0) < self.cfg.notify_cooldown:
            return
        if now - self._last_global < 3.0:
            return
        self._last_by_key[key] = now
        self._last_global = now
        title = "🚨 SSGuard: możliwy intruz!" if ev.level == "CRITICAL" else "⚠️ SSGuard: alert"
        body = f"{ev.process}\n{ev.raddr}:{ev.rport} → {ev.laddr}:{ev.lport}"
        if ev.reasons:
            body += "\n" + "\n".join(ev.reasons[:3])
        try:
            subprocess.Popen(
                ["notify-send", "-a", "SSGuard", "-i", "dialog-warning", title, body],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        except (FileNotFoundError, OSError):
            pass

    # ---------- zewnętrzny hook ----------
    def _hook(self, ev) -> None:
        if not self.cfg.hook:
            return
        path = Path(self.cfg.hook).expanduser()
        if not path.is_file():
            return
        try:
            proc = subprocess.Popen(
                [str(path)], stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            proc.stdin.write(json.dumps(ev.to_dict(), ensure_ascii=False).encode("utf-8"))
            proc.stdin.close()
        except (OSError, BrokenPipeError):
            pass

    def emit(self, ev) -> None:
        self._log(ev)
        if ev.kind == "ALERT":
            self._notify(ev)
            self._hook(ev)
            if self.cfg.terminal_bell:
                sys.stdout.write("\a")
                sys.stdout.flush()

    def close(self) -> None:
        if self._fh:
            try:
                self._fh.close()
            except OSError:
                pass
            self._fh = None

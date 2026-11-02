"""Struktura zdarzeń emitowanych przez SSGuard.

Rodzaje zdarzeń:
  NEW            – nowe połączenie (info lub alarm, gdy wynik >= próg)
  CLOSED         – zamknięcie śledzonego połączenia
  NEW_LISTEN     – nowy nasłuch na porcie
  LISTEN_CLOSED  – zniknięcie nasłuchu
  ALERT          – zdarzenie o wyniku >= alert_threshold (powiadomienia/hook)
"""
from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field


@dataclass
class Event:
    ts: float
    kind: str
    level: str = "INFO"
    score: int = 0
    proto: str = ""
    state: str = ""
    laddr: str = ""
    lport: int = 0
    raddr: str = ""
    rport: int = 0
    direction: str = ""
    process: str = ""
    reasons: list = field(default_factory=list)
    tags: list = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["ts_iso"] = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(self.ts))
        return d

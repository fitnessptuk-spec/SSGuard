"""Prezentacja: kolorowy widok „live” (odrysowywany) i linie zdarzeń (tryb stream)."""
from __future__ import annotations

import shutil
import time

KIND_LABELS = {
    "NEW": "NOWE",
    "CLOSED": "KONIEC",
    "NEW_LISTEN": "NOWY-NASŁUCH",
    "LISTEN_CLOSED": "NASŁUCH-KONIEC",
    "ALERT": "ALARM",
}
LEVEL_LABELS = {"CRITICAL": "KRYTYCZNY", "WARN": "OSTRZEŻENIE", "INFO": "INFO"}
LEVEL_CODES = {"CRITICAL": "1;31", "WARN": "33", "INFO": "2"}
DIR_LABELS = {"in": "wejściowe", "out": "wychodzące", "listen": "nasłuch"}


def trunc(s, n) -> str:
    s = str(s)
    return s if len(s) <= n else s[: max(1, n - 1)] + "…"


class UI:
    def __init__(self, color: bool = True):
        self.color = color

    def c(self, text: str, code: str) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if self.color else text

    def stream_line(self, ev) -> str:
        stamp = time.strftime("%H:%M:%S", time.localtime(ev.ts))
        lvl = LEVEL_LABELS.get(ev.level, ev.level)
        line = (
            f"{stamp} {KIND_LABELS.get(ev.kind, ev.kind):<14} {lvl:<11} {ev.proto:<3} "
            f"{ev.laddr}:{ev.lport} → {ev.raddr}:{ev.rport} "
            f"[{DIR_LABELS.get(ev.direction, ev.direction)}] {ev.process}"
        )
        if ev.reasons:
            line += " — " + " · ".join(ev.reasons)
        return self.c(line, LEVEL_CODES.get(ev.level, "0"))

    def render_live(self, rows, recent, stats, width, interval,
                    is_root, footer=True, header_error=None, learning=False) -> str:
        height = shutil.get_terminal_size((120, 30)).lines
        lines = []
        stamp = time.strftime("%a, %d %b %Y %H:%M:%S")
        title = (
            f"SSGUARD ▏ {stamp} ▏ gniazda: {stats['conns']} "
            f"▏ nasłuchy: {stats['listeners']} ▏ wejściowe: {stats['inbound']} "
            f"▏ alarmy w sesji: {stats['alerts']}"
        )
        lines.append(self.c(title, "1"))
        lines.append("─" * width)
        if header_error:
            lines.append(self.c(f"[!] {header_error}", "33"))
        if learning:
            lines.append(self.c(
                "🎓 tryb nauki – zapamiętuję normalny ruch (≈ = znany wzorzec, ✓ = whitelista)", "36"))
        if not is_root:
            lines.append(self.c(
                "ℹ  bez roota widzisz tylko własne procesy – uruchom przez sudo, aby zobaczyć wszystkich",
                "2"))
        show_reasons = width >= 110
        if show_reasons:
            head = (f"{'PRO':<4} {'LOKALNIE':<21} {'ZDALNIE':<21} "
                    f"{'KIER.':<10} {'PROCES':<22} {'POZIOM':<12} UZASADNIENIE")
        else:
            head = (f"{'PRO':<4} {'LOKALNIE':<21} {'ZDALNIE':<21} "
                    f"{'KIER.':<10} {'PROCES':<22} POZIOM")
        lines.append(self.c(head, "1"))

        max_rows = max(5, height - 12)
        for r in rows[:max_rows]:
            label = LEVEL_LABELS.get(r["level"], r["level"]) + (
                " ✓" if r["whitelisted"] else (" ≈" if r.get("known") else ""))
            code = ("32" if ((r["whitelisted"] or r.get("known")) and r["level"] == "INFO")
                    else LEVEL_CODES.get(r["level"], "0"))
            base = (f"{r['proto']:<4} {trunc(r['local'], 21):<21} {trunc(r['peer'], 21):<21} "
                    f"{DIR_LABELS.get(r['dir'], r['dir']):<10} "
                    f"{trunc(r['proc'], 22):<22} {label:<12} ")
            if show_reasons:
                base += trunc(r["reasons"], max(10, width - 93))
            lines.append(self.c(base, code))
        hidden = len(rows) - max_rows
        if hidden > 0:
            lines.append(self.c(f"… i {hidden} więcej (u góry najbardziej podejrzane)", "2"))

        lines.append("─" * width)
        lines.append(self.c("OSTATNIE ZDARZENIA", "1"))
        if recent:
            for ev in recent[-5:]:
                lines.append(" " + self.stream_line(ev))
        else:
            lines.append(self.c(" (cisza – brak zdarzeń)", "2"))
        if footer:
            lines.append("─" * width)
            lines.append(self.c(f"odświeżanie co {interval:g}s ▏ Ctrl+C = wyjście", "2"))
        return "\n".join(lines)

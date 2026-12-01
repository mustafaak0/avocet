"""Terminal output."""

from __future__ import annotations

import contextlib
import os
import sys

import avocet
from avocet.analytics.base import CATEGORIES, RANK
from avocet.report import Report
from avocet.util import seconds

ANSI = {
    "critical": "1;97;41",
    "high": "0;91",
    "medium": "0;93",
    "low": "0;96",
    "info": "0;90",
    "accent": "0;36",
    "dim": "0;90",
}
WIDTH = 118


class Console:
    def __init__(self, stream=None) -> None:
        self.stream = stream or sys.stdout
        with contextlib.suppress(AttributeError, ValueError):  # the stream may lack reconfigure()
            self.stream.reconfigure(errors="replace")
        self.color = "NO_COLOR" not in os.environ and getattr(self.stream, "isatty", lambda: False)()
        if self.color and sys.platform == "win32":
            os.system("")

    def paint(self, text: str, kind: str) -> str:
        code = ANSI.get(kind)
        return f"\033[{code}m{text}\033[0m" if self.color and code else text

    def line(self, text: str = "") -> None:
        print(text, file=self.stream, flush=True)

    def wrap(self, text: str, indent: int = 0) -> None:
        import textwrap

        for line in textwrap.wrap(text, WIDTH - indent) or [""]:
            self.line(" " * indent + line)

    def table(self, header: list[str], rows: list[list[str]], caps: list[int] | None = None, limit: int = 60) -> None:
        """Fixed-width table; every column but the last is capped, the last gets what is left."""
        widths = [
            max(len(cell) for cell in [header[index], *[row[index] for row in rows]]) for index in range(len(header))
        ]
        for index in range(len(widths) - 1):
            widths[index] = min(widths[index], caps[index] if caps else 28)
        room = WIDTH - sum(widths[:-1]) - 3 * (len(widths) - 1)
        widths[-1] = max(12, min(widths[-1], limit, room))
        self.line(
            "  "
            + self.paint("  ".join(header[index].ljust(widths[index]) for index in range(len(header))).rstrip(), "dim")
        )
        for row in rows:
            self.line(
                "  " + "  ".join(cell[: widths[index]].ljust(widths[index]) for index, cell in enumerate(row)).rstrip()
            )


def banner(out: Console, report: Report, started: float | None = None) -> None:
    out.line()
    out.line(
        out.paint(f"Avocet {avocet.__version__}", "accent")
        + f"  {report.scrub(report.title)}"
        + (
            f"  {out.paint('(' + report.options.min_severity + ' and above)', 'dim')}"
            if report.options.min_severity != "info"
            else ""
        )
    )
    out.line(report.overview_line())
    out.line(f"logs  {report.scrub(report.channels_line())}")
    out.line(f"events {report.scrub(report.ids_line())}")
    if report.info["undated"]:
        out.line(
            out.paint(
                f"{report.info['undated']:,} event(s) carry no usable timestamp and are left out of time-based rules",
                "dim",
            )
        )
    if report.options.anonymize:
        out.line(out.paint("identities anonymised", "dim"))
    for note in report.notes()[:6]:
        out.line(out.paint(f"note  {report.scrub(note)}", "dim"))
    out.line()


def alerts(out: Console, report: Report, show_advice: bool = False) -> None:
    out.line(out.paint("Alerts", "accent") + f"  {report.severity_line() or 'nothing matched a rule'}")
    for category, items in report.by_category():
        out.line()
        out.line(out.paint(CATEGORIES[category].upper(), "dim"))
        for alert in items:
            tag = out.paint(f"[{alert.severity.upper():8}]", alert.severity)
            out.line(f"  {tag} {out.paint(alert.rule, 'accent')} {report.scrub(alert.title)}")
            where = " · ".join(
                part
                for part in (report.scrub(alert.host), report.scrub(alert.actor), report.scrub(alert.target))
                if part
            )
            if where:
                out.line(f"            {cut(where, WIDTH - 12)}")
            if alert.summary:
                out.line(f"            {cut(report.scrub(alert.summary), WIDTH - 12)}")
            for line in alert.evidence[:6]:
                out.line(f"            {out.paint('•', 'dim')} {cut(report.scrub(line), WIDTH - 14)}")
            if show_advice:
                out.wrap(report.scrub(alert.definition.advice), 14)
    if not report.shown:
        out.line("  nothing matched a rule; the timeline and logon table below still show what happened")


def cut(text: str, width: int) -> str:
    """``text`` trimmed to ``width`` columns, with an ellipsis when something was cut."""
    return text if len(text) <= width else text[: width - 3] + "..."


def tables(out: Console, report: Report, top: int = 10) -> None:
    timeline = report.timeline_rows(top)
    if timeline:
        out.line()
        out.line(out.paint("Timeline (latest notable events)", "accent"))
        out.table(["time", "host", "event", "what", "actor", "detail"], timeline, [19, 24, 16, 26, 22])
    logons = report.logon_rows(top)
    if logons:
        out.line()
        out.line(out.paint("Logons (successful, by account / type / source)", "accent"))
        out.table(
            ["account", "logon type", "source", "logons", "fail", "hosts", "first", "last"],
            logons,
            [22, 24, 20, 6, 5, 5, 16],
        )


def severity_legend(out: Console) -> None:
    order = sorted(RANK, key=RANK.get)
    out.line("Severity thresholds: " + "  ".join(out.paint(name, name) for name in order))


def done(out: Console, started: float) -> None:
    import time

    out.line(out.paint(f"done in {seconds(time.perf_counter() - started)}", "dim"))

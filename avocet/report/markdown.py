"""Markdown report, for a ticket or a pull request."""

from __future__ import annotations

from datetime import datetime, timezone

import avocet
from avocet.analytics.base import CATEGORIES
from avocet.report import Report


def render(report: Report, limit: int = 400) -> str:
    lines = [
        f"# Avocet {avocet.__version__} - {report.scrub(report.title)}",
        "",
        report.overview_line() + f" - {severity_counts(report)}",
        "",
    ]
    if report.options.anonymize:
        lines += ["_Hosts, accounts, domains and addresses are pseudonyms (`--anonymize`)._", ""]
    if report.attack_map():
        lines += [f"ATT&CK: {', '.join(f'`{technique}`' for technique in report.attack_map())}", ""]
    lines += ["## Alerts", ""]
    if not report.shown:
        lines += ["Nothing matched a rule on the logs loaded.", ""]
    for category, items in report.by_category():
        lines += [f"### {CATEGORIES[category]}", ""]
        for alert in items:
            where = " · ".join(
                part
                for part in (report.scrub(alert.host), report.scrub(alert.actor), report.scrub(alert.target))
                if part
            )
            lines.append(f"- **{alert.severity.upper()}** `{alert.rule}` **{report.scrub(alert.title)}** - {where}")
            if alert.summary:
                lines.append(f"  - {report.scrub(alert.summary)}")
            lines += [f"  - {report.scrub(line)}" for line in alert.evidence]
            lines.append(f"  - _Next:_ {report.scrub(alert.definition.advice)}")
            lines.append(f"  - _Events:_ {'; '.join(report.scrub(ref) for ref in alert.refs[:4])}")
            lines.append("")
    lines += ["", "## Timeline", ""]
    lines += _table(["time (UTC)", "host", "event", "what", "actor", "detail"], report.timeline_rows(limit)) or [
        "_No notable events in the logs loaded._"
    ]
    lines += ["", "## Logons", ""]
    lines += _table(
        ["account", "logon type", "source", "logons", "failures", "hosts", "first", "last"], report.logon_rows(limit)
    ) or ["_No logon events in the logs loaded._"]
    notes = report.notes()
    if notes:
        lines += ["", "## Notes", ""] + [f"- {report.scrub(note)}" for note in notes]
    stamp = datetime.now(timezone.utc)
    lines += [
        "",
        f"Generated at {stamp:%Y-%m-%d %H:%M:%S} UTC with Avocet {avocet.__version__} (ATT&CK v{avocet.ATTACK_VERSION}).",
    ]
    return "\n".join(lines) + "\n"


def severity_counts(report: Report) -> str:
    counts = report.counts()
    return (
        " · ".join(
            f"{counts[name]} {name}" for name in ("critical", "high", "medium", "low", "info") if counts.get(name)
        )
        or "no alerts"
    )


def _table(header: list[str], rows: list[list[str]]) -> list[str]:
    if not rows:
        return []
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(cell.replace("|", "\\|") for cell in row) + " |" for row in rows]
    return lines

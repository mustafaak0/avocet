"""Self-contained HTML report."""

from __future__ import annotations

from datetime import datetime, timezone
from html import escape

import avocet
from avocet.analytics.base import CATEGORIES, RULES, SEVERITIES
from avocet.report import Report
from avocet.report.style import CSS
from avocet.util import clock, plural, span

TIMELINE_ROWS = 400
LOGON_ROWS = 200


def render(report: Report) -> str:
    counts = report.counts()
    info = report.info
    out = [
        '<!doctype html><html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        f"<title>Avocet {avocet.__version__} - {escape(report.scrub(report.title))}</title>",
        f"<style>{CSS}</style></head><body><main>",
        f"<header><h1><span>Avocet</span> {escape(report.scrub(report.title))}</h1>",
        f'<div class="sub">Windows event-log triage · generated {escape(_now())} UTC · ATT&CK v{avocet.ATTACK_VERSION}</div></header>',
        '<div class="cards">',
        _card(plural(info["events"], "event"), "loaded"),
        _card(str(len(info["hosts"])), "hosts"),
        _card(span(info["first"], info["last"]), "time covered"),
        _card(str(len(report.alerts)), "alerts", "t-critical" if counts.get("critical") else ""),
        "</div>",
        f'<div class="panel"><div>{escape(report.scrub(report.overview_line()))}</div>',
        f'<div class="note">logs: {escape(report.scrub(report.channels_line()))}</div>',
        f'<div class="note">events: {escape(report.scrub(report.ids_line(16)))}</div></div>',
    ]
    if report.options.anonymize:
        out.append('<p class="note">Hosts, accounts, domains and addresses are pseudonyms (--anonymize).</p>')
    out.append("<h2>Severity</h2>")
    out.append(_severity_table(counts))

    out.append("<h2>Alerts</h2>")
    if not report.shown:
        out.append('<p class="note">Nothing matched a rule on the logs loaded.</p>')
    for category, items in report.by_category():
        out.append(f"<h3>{escape(CATEGORIES[category])}</h3>")
        out += [_alert(report, alert) for alert in items]

    rows = report.timeline_rows(TIMELINE_ROWS)
    out.append("<h2>Timeline</h2>")
    if rows:
        out.append(_table(["time (UTC)", "host", "event", "what", "actor", "detail"], rows))
        if len(report.entries) > TIMELINE_ROWS:
            out.append(
                f'<p class="note">showing the latest {TIMELINE_ROWS} of {len(report.entries):,} notable events</p>'
            )
    else:
        out.append('<p class="note">No notable events in the logs loaded.</p>')

    logons = report.logon_rows(LOGON_ROWS)
    out.append("<h2>Logons</h2>")
    if logons:
        out.append(_table(["account", "logon type", "source", "logons", "failures", "hosts", "first", "last"], logons))
    else:
        out.append('<p class="note">No logon events in the logs loaded.</p>')

    attack = report.attack_map()
    if attack:
        out.append("<h2>ATT&CK coverage</h2>")
        out.append(
            _table(
                ["technique", "alerts", "rules"],
                [
                    [technique, str(len(alerts)), ", ".join(sorted({alert.rule for alert in alerts}))]
                    for technique, alerts in attack.items()
                ],
            )
        )

    notes = report.notes()
    if notes:
        out.append("<h2>Notes</h2><ul>" + "".join(f"<li>{escape(report.scrub(note))}</li>" for note in notes) + "</ul>")
    out.append(
        f"<footer>Avocet {avocet.__version__} ranks and explains; it does not decide. "
        f"{len(RULES)} rules; thresholds and their false positives are in docs/RULES.md.</footer>"
    )
    return "".join(out) + "</main></body></html>"


def _now() -> str:
    return f"{datetime.now(timezone.utc):%Y-%m-%d %H:%M:%S}"


def _card(number: str, label: str, tone: str = "") -> str:
    return f'<div class="card"><div class="n {tone}">{escape(number)}</div><div class="l">{escape(label)}</div></div>'


def _severity_table(counts: dict) -> str:
    rows = [
        [f'<span class="badge b-{name}">{name}</span>', str(counts.get(name, 0)), escape(_MEANING[name])]
        for name in SEVERITIES
    ]
    return _table(["severity", "alerts", "meaning"], rows, raw=True)


_MEANING = {
    "critical": "Something almost certainly succeeded: credentials dumped, a brute force followed by a logon, ransomware preparation.",
    "high": "A clear indicator of compromise or a control switched off.",
    "medium": "Needs a decision: a brute force, persistence, a suspicious command that has legitimate uses.",
    "low": "Context an analyst should know, often legitimate.",
    "info": "Observations with no action attached, for the record.",
}


def _table(header: list[str], rows: list[list[str]], raw: bool = False) -> str:
    cell = (lambda text: text) if raw else escape
    head = "".join(f"<th>{escape(name)}</th>" for name in header)
    body = "".join("<tr>" + "".join(f"<td>{cell(value)}</td>" for value in row) + "</tr>" for row in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def _alert(report: Report, alert) -> str:
    definition = alert.definition
    where = " · ".join(
        part for part in (report.scrub(alert.host), report.scrub(alert.actor), report.scrub(alert.target)) if part
    )
    evidence = "".join(f"<li>{escape(report.scrub(line))}</li>" for line in alert.evidence)
    meta = " ".join(
        part
        for part in (
            f"{alert.count:,} event(s)" if alert.count > 1 else "",
            report.scrub(span_text(alert)),
            escape(where),
        )
        if part
    )
    techniques = " ".join(f"<code>{escape(technique)}</code>" for technique in alert.attack)
    refs = "; ".join(report.scrub(ref) for ref in alert.refs[:8])
    return (
        f'<div class="alert s-{alert.severity}">'
        f'<h4><span class="badge b-{alert.severity}">{alert.severity}</span> '
        f'<span class="rule">{alert.rule}</span>{escape(report.scrub(alert.title))}</h4>'
        f'<div class="meta">{meta}</div>'
        + (f"<p>{escape(report.scrub(alert.summary))}</p>" if alert.summary else "")
        + (f"<ul>{evidence}</ul>" if evidence else "")
        + f'<div class="advice"><b>Next.</b> {escape(definition.advice)}</div>'
        + (
            f"<details><summary>what else triggers it, and where to look</summary><div>{escape(definition.false_positives)}"
            f'<div class="note">events: {refs}</div></div></details>'
            if definition.false_positives or refs
            else ""
        )
        + (f'<div class="note">{techniques}</div>' if techniques else "")
        + "</div>"
    )


def span_text(alert) -> str:
    if alert.first is None:
        return ""
    if alert.first == alert.last:
        return f"at {clock(alert.first)} UTC"
    return f"{clock(alert.first)} to {clock(alert.last)} UTC"

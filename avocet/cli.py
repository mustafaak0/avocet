"""Command line interface for Avocet."""

from __future__ import annotations

import argparse
import os
import sys
import time
from collections import Counter
from datetime import datetime, timezone

import avocet.report.console as console
import avocet.report.files as files
import avocet.report.html as html
import avocet.report.markdown as markdown
from avocet import ATTACK_VERSION, __version__
from avocet.analytics import CATEGORIES, RULES, SEVERITIES, Options, analyze, rule_catalog
from avocet.analytics.base import RANK
from avocet.ioc import parse as parse_indicators
from avocet.loaders import LoadError, LoadOptions, load
from avocet.model import CHANNELS
from avocet.report import Report, ReportOptions
from avocet.util import clock, plural, span

EPILOG = """examples:
  avocet scan export.xml                        triage: alerts, timeline and logons on the terminal
  avocet scan logs/                             every XML, JSON, CSV and .evtx file under logs/, as one case
  avocet scan Security.evtx --ioc iocs.txt      bring your own addresses, domains and hashes
  avocet scan export.xml --anonymize --no-out   pseudonyms instead of host and user names (sharing a report)
  avocet scan export.xml --min-severity high --fail-on high     automation: exit code 3 on high or critical
  avocet info export.json                       what the file contains and how it was read
  avocet timeline export.xml --limit 40         the notable events, newest first
  avocet logons export.xml                      successful logons by account, type and source
  avocet rules                                  the rule catalogue

how to export on the host (PowerShell, as administrator for the Security log):
  wevtutil epl Security Security.evtx            copy the .evtx; Avocet reads it through wevtutil on Windows
  wevtutil qe Security /f:xml > Security.xml     or export XML, which keeps the field names
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="avocet",
        description=(
            "Windows event-log triage: brute force, Kerberos abuse, credential dumping, persistence, "
            "defense tampering and Defender detections from exported events."
        ),
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"avocet {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser("scan", help="triage logs: alerts, a timeline and the logon table")
    scan.add_argument("paths", nargs="+", metavar="PATH", help=".xml, .json, .jsonl, .csv, .evtx files, or directories")
    scan.add_argument(
        "--out", metavar="DIR", default="avocet-results", help="output directory (default: ./avocet-results)"
    )
    scan.add_argument("--no-out", action="store_true", help="print the report only, write no files")
    scan.add_argument(
        "--min-severity", choices=SEVERITIES, default="info", help="lowest severity to report (default: info)"
    )
    scan.add_argument(
        "--fail-on", choices=SEVERITIES, default=None, help="exit with 3 when an alert of this severity or higher fires"
    )
    scan.add_argument("--advice", action="store_true", help="print the recommended next step under every alert")
    scan.add_argument(
        "--top", type=int, default=10, metavar="N", help="rows in the timeline and logon tables (default: 10)"
    )
    scan.add_argument(
        "--anonymize",
        action="store_true",
        help="replace host, account, domain and address names with stable pseudonyms",
    )
    scan.add_argument("--salt", default="avocet", help="salt for --anonymize, so two reports share the same pseudonyms")
    _inputs(scan)
    _thresholds(scan)

    info = commands.add_parser("info", help="what the files contain and how they were read")
    info.add_argument("paths", nargs="+", metavar="PATH")
    _inputs(info)

    timeline = commands.add_parser("timeline", help="notable events in time order")
    timeline.add_argument("paths", nargs="+", metavar="PATH")
    timeline.add_argument("--limit", type=int, default=40, metavar="N", help="rows (default: 40, the newest)")
    timeline.add_argument("--first", action="store_true", help="show the oldest rows instead of the newest")
    timeline.add_argument("--anonymize", action="store_true")
    timeline.add_argument("--csv", metavar="PATH", help="also write a CSV file")
    _inputs(timeline)

    logons = commands.add_parser("logons", help="successful logons by account, type and source")
    logons.add_argument("paths", nargs="+", metavar="PATH")
    logons.add_argument("--limit", type=int, default=40, metavar="N")
    logons.add_argument("--anonymize", action="store_true")
    logons.add_argument("--csv", metavar="PATH", help="also write a CSV file")
    _inputs(logons)

    rules = commands.add_parser("rules", help="list the detection rules")
    rules.add_argument("--id", metavar="RULE", help="show one rule in detail")

    doc = commands.add_parser("rules-doc", help="generate docs/RULES.md from the rule catalogue")
    doc.add_argument("path", nargs="?", default="docs/RULES.md")
    return parser


def _inputs(sub: argparse.ArgumentParser) -> None:
    sub.add_argument(
        "--channel", metavar="NAME", default="", help="log name for exports that do not say (for example 'Security')"
    )
    sub.add_argument("--computer", metavar="NAME", default="", help="computer name for exports that do not say")
    sub.add_argument("--no-evtx", action="store_true", help="never run wevtutil; read exported text files only")
    sub.add_argument(
        "--ioc",
        metavar="FILE",
        default=None,
        help="indicators to match: addresses, domains, hashes, one or more per line",
    )


def _thresholds(sub: argparse.ArgumentParser) -> None:
    sub.add_argument(
        "--failures",
        type=int,
        default=Options.failures,
        metavar="N",
        help="failed logons that count as guessing (default: 10)",
    )
    sub.add_argument(
        "--window", type=int, default=Options.window, metavar="SECONDS", help="burst window (default: 600)"
    )
    sub.add_argument(
        "--spray", type=int, default=Options.spray, metavar="N", help="distinct accounts that make a spray (default: 8)"
    )
    sub.add_argument(
        "--hosts",
        type=int,
        default=Options.hosts,
        metavar="N",
        help="hosts an account must touch to be 'spread' (default: 4)",
    )


def _load(args: argparse.Namespace):
    return load(list(args.paths), LoadOptions(args.channel, args.computer, args.no_evtx))


def _analyze(logset, args: argparse.Namespace):
    options = Options(
        failures=max(2, getattr(args, "failures", Options.failures)),
        window=max(30, getattr(args, "window", Options.window)),
        spray=max(3, getattr(args, "spray", Options.spray)),
        hosts=max(2, getattr(args, "hosts", Options.hosts)),
    )
    ioc_notes: list[str] = []
    if getattr(args, "ioc", None):
        try:
            with open(args.ioc, encoding="utf-8", errors="replace") as handle:
                indicators, rejected = parse_indicators(handle.read())
        except OSError as exc:
            raise LoadError(f"cannot read the indicator file: {exc.strerror or exc}") from exc
        if not indicators:
            raise LoadError(f"no addresses, domains or hashes were found in {args.ioc}")
        options.iocs = indicators
        kinds = _kind_counts(indicators)
        ioc_notes.append(f"{len(indicators)} indicator(s) read from {os.path.basename(args.ioc)} ({kinds})")
    context, alerts = analyze(logset.events, options)
    context.notes[:0] = ioc_notes
    return Report(
        logset,
        context,
        alerts,
        ReportOptions(
            getattr(args, "anonymize", False), getattr(args, "salt", "avocet"), getattr(args, "min_severity", "info")
        ),
    )


def _kind_counts(indicators) -> str:
    counts: dict[str, int] = {}
    for indicator in indicators:
        counts[indicator.kind] = counts.get(indicator.kind, 0) + 1
    return ", ".join(f"{count} {kind}{'s' if count != 1 else ''}" for kind, count in sorted(counts.items()))


def _write(path: str, text: str) -> None:
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def _cmd_scan(args: argparse.Namespace, out: console.Console) -> int:
    started = time.perf_counter()
    report = _analyze(_load(args), args)
    console.banner(out, report)
    console.alerts(out, report, args.advice)
    console.tables(out, report, args.top)
    out.line()
    if not args.no_out:
        stem = os.path.splitext(os.path.basename(args.paths[0]))[0].rstrip("\\/")
        if len(args.paths) > 1:
            stem += f"+{len(args.paths) - 1}"
        folder = os.path.join(args.out, f"{stem}-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}")
        outputs = {
            "html": os.path.join(folder, "report.html"),
            "markdown": os.path.join(folder, "report.md"),
            "json": os.path.join(folder, "results.json"),
            **{name: os.path.join(folder, name) for name in files.CSV_FILES.values()},
        }
        for kind, path in outputs.items():
            if kind in files.CSV_FILES:
                _write(path, files.table(kind, report))
            elif kind == "html":
                _write(path, html.render(report))
            elif kind == "markdown":
                _write(path, markdown.render(report))
            else:
                _write(path, files.json_text(report))
            out.line(f"{out.paint(kind, 'dim')}  {path}")
    console.done(out, started)
    if args.fail_on:
        return 3 if any(RANK[alert.severity] <= RANK[args.fail_on] for alert in report.alerts) else 0
    return 0


def _cmd_info(args: argparse.Namespace, out: console.Console) -> int:
    logset = _load(args)
    out.line(f"{out.paint('Avocet', 'accent')} input information")
    total = 0
    for source in logset.sources:
        out.line(
            f"  {os.path.basename(source.path)[:60]:<60} {source.format:<5} {source.events:>8,} event(s)"
            + (f"  {source.skipped:,} unparsable" if source.skipped else "")
        )
        for note in source.notes[:3]:
            out.line(out.paint(f"      {note}", "dim"))
        total += source.events
    out.line(f"  {'total':<60} {'':<5} {total:>8,} event(s)")
    if not total:
        for note in logset.notes:
            out.line(out.paint(f"  error  {note}", "dim"))
        return 2
    context, _ = analyze(logset.events, Options())
    hosts = sorted({event.host for event in logset.events})
    stamps = [event.time for event in logset.events if event.time is not None]
    out.line(f"  time      {clock(min(stamps))} to {clock(max(stamps))} ({span(min(stamps), max(stamps))})")
    out.line(f"  hosts     {len(hosts)}: " + ", ".join(hosts[:6]) + (" ..." if len(hosts) > 6 else ""))
    logs: dict[str, int] = {}
    for event in logset.events:
        name = CHANNELS.get(event.channel, event.channel)
        logs[name] = logs.get(name, 0) + 1
    out.line(
        "  logs      "
        + " · ".join(f"{name} {count:,}" for name, count in sorted(logs.items(), key=lambda pair: -pair[1]))
    )
    ids = Counter(event.label for event in logset.events)
    out.line("  events    " + " · ".join(f"{name} {count:,}" for name, count in ids.most_common(12)))
    positional = sum(1 for event in logset.events if event.layout == "positional")
    if positional:
        out.line(
            out.paint(
                f"  note      {plural(positional, 'event')} came without field names; names were reconstructed from the value order",
                "dim",
            )
        )
    for note in logset.notes[:6]:
        out.line(out.paint(f"  note      {note}", "dim"))
    return 0


def _cmd_table(args: argparse.Namespace, out: console.Console) -> int:
    logset = _load(args)
    report = _analyze(logset, args)
    if args.command == "timeline":
        header, rows = (
            ["time", "host", "event", "what", "actor", "detail"],
            report.timeline_rows(args.limit, latest=not args.first),
        )
        caps = [19, 24, 16, 26, 22]
        title = f"Timeline ({'oldest' if args.first else 'newest'} {min(args.limit, len(report.entries))} of {len(report.entries):,} notable events)"
    else:
        header, rows = (
            ["account", "logon type", "source", "logons", "fail", "hosts", "first", "last"],
            report.logon_rows(args.limit),
        )
        caps = [22, 24, 20, 6, 5, 5, 16]
        title = (
            f"Logons (top {min(args.limit, len(report.logons))} of {len(report.logons):,} account / type / source rows)"
        )
    out.line(out.paint(title, "accent"))
    out.table(header, rows, caps)
    if not rows:
        out.line("  nothing to show: the logs loaded carry none of these events")
    if args.csv:
        _write(
            args.csv, files.csv_text(files.TIMELINE_HEADER if args.command == "timeline" else files.LOGON_HEADER, rows)
        )
        out.line(out.paint(f"csv  {args.csv}", "dim"))
    return 0


def _cmd_rules(args: argparse.Namespace, out: console.Console) -> int:
    if args.id:
        if args.id not in RULES:
            out.line(f"error: no rule {args.id}")
            return 2
        rule = RULES[args.id]
        out.line(f"{out.paint(rule.id, 'accent')} {rule.title}")
        for key, value in (
            ("severity", rule.severity),
            ("category", CATEGORIES[rule.category]),
            ("summary", rule.summary),
            ("sources", ", ".join(rule.sources)),
            ("attack", " ".join(rule.attack)),
            ("advice", rule.advice),
            ("false positives", rule.false_positives),
        ):
            if value:
                out.wrap(f"{key:<16} {value}", 2)
        return 0
    catalog = rule_catalog()
    out.line(f"{out.paint('Avocet rules', 'accent')}  {len(catalog)} rules, ATT&CK v{ATTACK_VERSION}")
    by_category: dict[str, list] = {}
    for rule in catalog:
        by_category.setdefault(rule.category, []).append(rule)
    for category, label in CATEGORIES.items():
        if category not in by_category:
            continue
        out.line()
        out.line(out.paint(label.upper(), "dim"))
        for rule in by_category[category]:
            out.line(f"  {out.paint(rule.id, 'accent')} {out.paint(f'{rule.severity:<8}', rule.severity)} {rule.title}")
            out.wrap(rule.summary, 27)
    return 0


def _cmd_rules_doc(args: argparse.Namespace, out: console.Console) -> int:
    _write(args.path, files.rules_document())
    out.line(f"wrote {args.path}")
    return 0


_HANDLERS = {
    "scan": _cmd_scan,
    "info": _cmd_info,
    "timeline": _cmd_table,
    "logons": _cmd_table,
    "rules": _cmd_rules,
    "rules-doc": _cmd_rules_doc,
}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    out = console.Console()
    try:
        return _HANDLERS[args.command](args, out)
    except LoadError as exc:
        out.line(f"error: {exc}")
        return 2
    except FileNotFoundError as exc:
        out.line(f"error: {exc.filename} not found")
        return 2
    except KeyboardInterrupt:
        out.line()
        out.line("interrupted")
        return 130


if __name__ == "__main__":
    sys.exit(main())

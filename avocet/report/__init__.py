"""The assembled report every output format renders."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import avocet
from avocet.analytics.base import CATEGORIES, RULES, SEVERITIES, Alert, Context, visible
from avocet.analytics.overview import LogonRow, logon_table, overview, timeline
from avocet.scrub import Scrubber
from avocet.util import clock, listing, span


@dataclass
class ReportOptions:
    anonymize: bool = False
    salt: str = "avocet"
    min_severity: str = "info"


#: Longest string a report puts out; the console trims further to its width.
TEXT_LIMIT = 600


@dataclass
class Report:
    """Alerts, the notable timeline and the logon table over one loaded set of logs."""

    logset: Any
    context: Context
    alerts: list[Alert]
    options: ReportOptions = field(default_factory=ReportOptions)

    def __post_init__(self) -> None:
        self.shown = [alert for alert in self.alerts if visible(alert, self.options.min_severity)]
        self.info = overview(self.context)
        self.entries = timeline(self.context)
        self.logons = logon_table(self.context)
        self._scrubber = Scrubber(self.logset.events, self.options.salt) if self.options.anonymize else None

    def scrub(self, text: str) -> str:
        """Pseudonyms instead of identities when ``--anonymize`` is on; always trimmed to a reportable length.

        Every string that leaves a report passes through here: the logs are hostile input, and a crafted
        field of any length must not become an unbounded line in a ticket.
        """
        if self._scrubber:
            text = self._scrubber.scrub(text)
        return text if len(text) <= TEXT_LIMIT else text[: TEXT_LIMIT - 3] + "..."

    @property
    def title(self) -> str:
        names = [source.path.replace("\\", "/").rsplit("/", 1)[-1] for source in self.logset.sources if source.events]
        return ", ".join(names[:3]) + (f" (+{len(names) - 3})" if len(names) > 3 else "")

    def counts(self) -> Counter:
        return Counter(alert.severity for alert in self.alerts)

    def severity_line(self) -> str:
        counts = self.counts()
        return " · ".join(f"{counts[name]} {name}" for name in SEVERITIES if counts.get(name))

    def by_category(self) -> list[tuple[str, list[Alert]]]:
        grouped: dict[str, list[Alert]] = {}
        for alert in self.shown:
            grouped.setdefault(alert.definition.category, []).append(alert)
        return [(category, grouped[category]) for category in CATEGORIES if category in grouped]

    def notes(self) -> list[str]:
        return list(
            dict.fromkeys(
                self.logset.notes
                + [note for source in self.logset.sources for note in source.notes]
                + self.context.notes
            )
        )

    def attack_map(self) -> dict[str, list[Alert]]:
        mapped: dict[str, list[Alert]] = {}
        for alert in self.alerts:
            for technique in alert.attack:
                mapped.setdefault(technique, []).append(alert)
        return dict(sorted(mapped.items()))

    def channels_line(self) -> str:
        return listing(self.info["channels"], 8)

    def ids_line(self, limit: int = 12) -> str:
        return listing(self.info["ids"], limit)

    def overview_line(self) -> str:
        return (
            f"{self.info['events']:,} events · {len(self.info['hosts'])} host(s) · "
            f"{clock(self.info['first'])} to {clock(self.info['last'])} UTC ({span(self.info['first'], self.info['last'])})"
        )

    def logon_rows(self, limit: int) -> list[list[str]]:
        """``account, logon type, source, logons, failures, hosts, first, last`` for the top rows."""
        return [
            [
                self.scrub(row.account),
                row.logon_type,
                self.scrub(row.source),
                str(row.count),
                str(row.failures),
                str(row.hosts),
                clock(row.first)[:16],
                clock(row.last)[:16],
            ]
            for row in self.logons[:limit]
        ]

    def timeline_rows(self, limit: int, latest: bool = True) -> list[list[str]]:
        """``time, host, event, what, actor, detail``; the latest ``limit`` entries unless ``latest`` is false."""
        entries = self.entries[-limit:] if latest else self.entries[:limit]
        return [
            [
                clock(entry.time),
                self.scrub(entry.host),
                entry.source,
                entry.what,
                self.scrub(entry.actor),
                self.scrub(entry.detail)[:120],
            ]
            for entry in entries
        ]

    def to_dict(self) -> dict[str, Any]:
        """Everything, machine-readable."""
        hosts = [self.scrub(host) for host in self.info["hosts"]]
        return {
            "tool": "avocet",
            "version": avocet.__version__,
            "attack_version": avocet.ATTACK_VERSION,
            "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "inputs": [source.path for source in self.logset.sources],
            "anonymized": bool(self._scrubber),
            "summary": {
                "events": self.info["events"],
                "events_without_timestamp": self.info["undated"],
                "hosts": hosts,
                "first": clock(self.info["first"]),
                "last": clock(self.info["last"]),
                "logs": dict(self.info["channels"]),
                "event_ids": dict(self.info["ids"]),
                "alerts": dict(self.counts()),
            },
            "notes": [self.scrub(note) for note in self.notes()],
            "alerts": [self._scrub_alert(alert.to_dict()) for alert in self.alerts],
            "timeline": [
                {
                    "time": clock(entry.time),
                    "host": self.scrub(entry.host),
                    "event": entry.source,
                    "what": entry.what,
                    "actor": self.scrub(entry.actor),
                    "detail": self.scrub(entry.detail),
                    "attack": list(entry.attack),
                    "ref": self.scrub(entry.ref),
                }
                for entry in self.entries
            ],
            "logons": [
                {
                    "account": self.scrub(row.account),
                    "logon_type": row.logon_type,
                    "source": self.scrub(row.source),
                    "logons": row.count,
                    "failures": row.failures,
                    "hosts": row.hosts,
                    "first": clock(row.first),
                    "last": clock(row.last),
                }
                for row in self.logons
            ],
            "attack": {technique: [alert.rule for alert in alerts] for technique, alerts in self.attack_map().items()},
            "rules": {rule_id: RULES[rule_id].to_dict() for rule_id in sorted({alert.rule for alert in self.alerts})},
        }

    def _scrub_alert(self, data: dict[str, Any]) -> dict[str, Any]:
        for key in ("title", "summary", "host", "actor", "target"):
            data[key] = self.scrub(data[key])
        data["evidence"] = [self.scrub(line) for line in data["evidence"]]
        data["events"] = [self.scrub(ref) for ref in data["events"]]
        return data


__all__ = ["LogonRow", "Report", "ReportOptions"]

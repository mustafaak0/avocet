"""Alert model, the rule catalogue and the shared plumbing every analyzer reports through."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from avocet.model import Event

SEVERITIES = ("critical", "high", "medium", "low", "info")
RANK = {name: index for index, name in enumerate(SEVERITIES)}

CATEGORIES = {
    "logon": "Logons and brute force",
    "kerberos": "Kerberos abuse",
    "credential-access": "Credential access",
    "execution": "Suspicious execution",
    "persistence": "Persistence and account manipulation",
    "defense": "Defense evasion and tampering",
    "discovery": "Discovery",
    "detections": "Platform detections and threat intelligence",
}

#: The accounts every Windows host logs in a hundred times a day; never the subject of an alert.
WELL_KNOWN = frozenset(
    {
        "system",
        "local service",
        "network service",
        "anonymous logon",
        "defaultaccount",
        "wdagutilityaccount",
        "dwm-1",
        "dwm-2",
    }
)
_DWM = re.compile(r"^(dwm|umfd)-\d+$", re.I)


@dataclass(frozen=True)
class Rule:
    """Static description of a detection; alerts only carry the rule id."""

    id: str
    title: str
    severity: str
    category: str
    summary: str
    advice: str
    attack: tuple[str, ...] = ()
    false_positives: str = ""
    sources: tuple[str, ...] = ()  # the logs and event ids the rule reads

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "summary": self.summary,
            "advice": self.advice,
            "attack": list(self.attack),
            "false_positives": self.false_positives,
            "sources": list(self.sources),
        }


@dataclass
class Alert:
    """One finding: a rule that fired on one host for one actor and target."""

    rule: str
    host: str = ""
    actor: str = ""
    target: str = ""
    summary: str = ""
    evidence: list[str] = field(default_factory=list)
    count: int = 1
    first: datetime | None = None
    last: datetime | None = None
    refs: list[str] = field(default_factory=list)  # file and record number of the events behind it
    severity: str = ""  # may be raised above the rule's default
    label: str = ""  # optional refined title, for example "password spraying"

    @property
    def definition(self) -> Rule:
        return RULES[self.rule]

    @property
    def title(self) -> str:
        return self.label or self.definition.title

    @property
    def attack(self) -> tuple[str, ...]:
        return self.definition.attack

    def to_dict(self) -> dict[str, Any]:
        rule = self.definition
        return {
            "id": self.rule,
            "title": self.title,
            "severity": self.severity,
            "category": rule.category,
            "category_name": CATEGORIES[rule.category],
            "summary": self.summary,
            "host": self.host,
            "actor": self.actor,
            "target": self.target,
            "evidence": self.evidence,
            "count": self.count,
            "first": self.first.isoformat() if self.first else None,
            "last": self.last.isoformat() if self.last else None,
            "events": self.refs[:50],
            "attack": list(rule.attack),
            "advice": rule.advice,
            "false_positives": rule.false_positives,
        }


RULES: dict[str, Rule] = {}
ANALYZERS: list[tuple[str, Callable[[Context], list[Alert]]]] = []


def rule(
    rule_id: str,
    title: str,
    severity: str,
    category: str,
    summary: str,
    advice: str,
    attack: tuple[str, ...] = (),
    false_positives: str = "",
    sources: tuple[str, ...] = (),
) -> str:
    """Register a rule description and return its id."""
    assert severity in SEVERITIES and category in CATEGORIES, rule_id
    assert rule_id not in RULES, f"duplicate rule {rule_id}"
    RULES[rule_id] = Rule(rule_id, title, severity, category, summary, advice, attack, false_positives, sources)
    return rule_id


def analyzer(function: Callable[[Context], list[Alert]]) -> Callable[[Context], list[Alert]]:
    """Register a function that takes a :class:`Context` and returns alerts."""
    ANALYZERS.append((function.__name__, function))
    return function


def make(rule_id: str, host: str = "", actor: str = "", target: str = "", summary: str = "", **fields: Any) -> Alert:
    """Build an alert; an empty ``severity`` means the rule's default."""
    if not fields.get("severity"):
        fields["severity"] = RULES[rule_id].severity
    return Alert(rule_id, host=host, actor=actor, target=target, summary=summary, **fields)


def visible(alert: Alert, min_severity: str) -> bool:
    return RANK[alert.severity] <= RANK[min_severity]


def well_known(user: str) -> bool:
    """True for the session and logon accounts that appear on every host."""
    user = (user or "").strip().lower()
    return not user or user in WELL_KNOWN or user.endswith("$") or bool(_DWM.match(user))


def bursts(events: list[Event], window: int, minimum: int) -> tuple[int, list[Event]]:
    """Largest number of events (time-sorted) falling in any ``window`` seconds, with those events."""
    best, start, sample = 0, 0, []
    for end, event in enumerate(events):
        if event.time is None:
            continue
        while (event.time - events[start].time).total_seconds() > window:
            start += 1
        if end - start + 1 > best:
            best, sample = end - start + 1, events[start : end + 1]
    return best, (sample if best >= minimum else [])


def group(events: list[Event], key: Callable[[Event], str]) -> dict[str, list[Event]]:
    grouped: dict[str, list[Event]] = {}
    for event in events:
        grouped.setdefault(key(event), []).append(event)
    return grouped


def timed(events: list[Event], limit: int = 6) -> dict[str, Any]:
    """``first``, ``last``, ``count`` and ``refs`` for an alert built from a list of events."""
    stamps = [event.time for event in events if event.time is not None]
    return {
        "count": len(events),
        "first": min(stamps) if stamps else None,
        "last": max(stamps) if stamps else None,
        "refs": list(dict.fromkeys(event.ref for event in events))[:limit],
    }


def route(events: list[Event]) -> str:
    """``from`` and ``to`` times as one string for evidence."""
    stamps = [event.time for event in events if event.time is not None]
    if not stamps:
        return ""
    if len(stamps) == 1:
        return f"at {stamps[0]:%Y-%m-%d %H:%M:%S}"
    return f"between {min(stamps):%Y-%m-%d %H:%M:%S} and {max(stamps):%Y-%m-%d %H:%M:%S} UTC"


def since(stamp: datetime | None, seconds: int) -> datetime | None:
    return stamp + timedelta(seconds=seconds) if stamp else None


class Context:
    """Every dated event, indexed by log and event id, plus the options and a place for notes."""

    def __init__(self, events: list[Event], options: Any) -> None:
        self.options = options
        self.notes: list[str] = []
        dated = [event for event in events if event.time is not None]
        dated.sort(key=lambda event: (event.time, event.source, event.index))
        self.events = dated
        self.undated = sum(1 for event in events if event.time is None)
        self.index: dict[tuple[str, int], list[Event]] = {}
        for event in dated:
            self.index.setdefault((event.channel, event.eid), []).append(event)
        self._commands: list | None = None
        self._scripts: list | None = None

    def select(self, channel: str, *eids: int) -> list[Event]:
        """Events of one log class and the given ids, in time order."""
        found: list[Event] = []
        for eid in eids:
            found += self.index.get((channel, eid), ())
        found.sort(key=lambda event: event.time)
        return found

    def hosts(self, events: list[Event]) -> list[str]:
        return sorted({event.host for event in events})

    def commands(self) -> list:
        """Process creations from every source, as :class:`avocet.analytics.commands.Command`."""
        if self._commands is None:
            from avocet.analytics.commands import collect_commands

            self._commands = collect_commands(self)
        return self._commands

    def script_blocks(self) -> list:
        """PowerShell script blocks, reassembled from their parts."""
        if self._scripts is None:
            from avocet.analytics.commands import collect_script_blocks

            self._scripts = collect_script_blocks(self)
        return self._scripts


def run(context: Context) -> list[Alert]:
    """Run every analyzer; one that raises is recorded as a note instead of ending the run."""
    alerts: list[Alert] = []
    for name, function in ANALYZERS:
        try:
            alerts += function(context)
        except Exception as exc:  # noqa: BLE001 - a broken rule must not take the report down
            context.notes.append(f"analyzer {name} failed: {exc.__class__.__name__}: {exc}")
    alerts = [alert for alert in alerts if alert.rule in RULES]
    never = datetime.max.replace(tzinfo=timezone.utc)
    alerts.sort(key=lambda alert: (RANK[alert.severity], alert.first or never, alert.rule, alert.host))
    return alerts


def rule_catalog() -> list[Rule]:
    return [RULES[rule_id] for rule_id in sorted(RULES)]


def counts_by(events: list[Event], value: Callable[[Event], str]) -> str:
    from avocet.util import listing

    return listing(Counter(value(event) for event in events if value(event)))

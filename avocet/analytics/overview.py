"""What else an analyst needs to see: a timeline of notable events and the logon table."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime

from avocet.analytics.base import Context, group
from avocet.analytics.commands import basename
from avocet.model import CHANNELS, Event, logon_type_name


@dataclass(slots=True)
class Entry:
    """One line of the timeline: an event worth reading even when no rule fired."""

    time: datetime
    host: str
    source: str  # for example "Security 4698"
    what: str
    actor: str
    detail: str
    attack: tuple[str, ...]
    ref: str


@dataclass(slots=True)
class LogonRow:
    """Successful and failed logons of one account, one logon type, from one source."""

    account: str
    logon_type: str
    source: str
    count: int
    failures: int
    first: datetime
    last: datetime
    hosts: int


#: (log, event id) -> (what happened, ATT&CK techniques). Only events that mean something out of context.
NOTABLE: dict[tuple[str, int], tuple[str, tuple[str, ...]]] = {
    ("security", 1102): ("Audit log cleared", ("T1070.001",)),
    ("security", 4648): ("Explicit credentials used", ("T1134.002",)),
    ("security", 4698): ("Scheduled task registered", ("T1053.005",)),
    ("security", 4699): ("Scheduled task deleted", ("T1053.005",)),
    ("security", 4702): ("Scheduled task updated", ("T1053.005",)),
    ("security", 4719): ("Audit policy changed", ("T1562.002",)),
    ("security", 4720): ("Account created", ("T1136",)),
    ("security", 4722): ("Account enabled", ("T1098",)),
    ("security", 4723): ("Password change attempted", ("T1098",)),
    ("security", 4724): ("Password reset", ("T1098",)),
    ("security", 4725): ("Account disabled", ("T1531",)),
    ("security", 4726): ("Account deleted", ("T1531",)),
    ("security", 4728): ("Member added to a global group", ("T1098",)),
    ("security", 4732): ("Member added to a local group", ("T1098",)),
    ("security", 4740): ("Account locked out", ("T1110",)),
    ("security", 4742): ("Computer account changed", ("T1078.002",)),
    ("security", 4756): ("Member added to a universal group", ("T1098",)),
    ("security", 4765): ("SID History added", ("T1134.005",)),
    ("security", 4794): ("Directory Services Restore Mode password changed", ("T1098",)),
    ("system", 104): ("Event log cleared", ("T1070.001",)),
    ("system", 7045): ("Service installed", ("T1543.003",)),
    ("system", 7040): ("Service start type changed", ("T1562.001",)),
    ("taskscheduler", 106): ("Scheduled task registered", ("T1053.005",)),
    ("taskscheduler", 140): ("Scheduled task updated", ("T1053.005",)),
    ("taskscheduler", 141): ("Scheduled task deleted", ("T1053.005",)),
    ("defender", 1116): ("Malware detected", ()),
    ("defender", 1117): ("Threat action taken", ()),
    ("defender", 5001): ("Real-time protection disabled", ("T1562.001",)),
    ("sysmon", 4): ("Sysmon service state changed", ("T1562.001",)),
    ("sysmon", 16): ("Sysmon configuration changed", ("T1562.001",)),
    ("sysmon", 19): ("WMI filter created", ("T1546.003",)),
    ("sysmon", 20): ("WMI consumer created", ("T1546.003",)),
    ("sysmon", 21): ("WMI filter-to-consumer binding created", ("T1546.003",)),
    ("sysmon", 25): ("Process tampering detected", ("T1055",)),
}


def _detail(event: Event) -> tuple[str, str]:
    """``(who, what)`` for a notable event, in the event's own terms."""
    eid, data = event.eid, event
    if eid in {4648}:
        return (
            event.subject,
            f"as {event.account} for {data.get('TargetServerName') or 'a local logon'} from {basename(data.get('ProcessName'))}",
        )
    if eid in {4698, 4699, 4702, 106, 140, 141}:
        return event.actor, data.get("TaskName", default="?")
    if eid in {4720, 4722, 4723, 4724, 4725, 4726, 4740}:
        return event.subject, event.account
    if eid in {4728, 4732, 4756}:
        return event.subject, f"{data.get('MemberName', default='?')} into {event.target_user}"
    if eid in {4742, 4765, 4794}:
        return event.subject, data.get("TargetUserName", default="?")
    if eid == 4719:
        return event.subject, data.get("CategoryId", default="?")
    if eid == 104:
        return event.subject or event.sid or "unknown", f"the {data.get('LogName', default='(unnamed)')} log"
    if eid == 1102:
        return event.subject or event.sid or "unknown", "the audit log"
    if eid == 7045:
        return event.sid or "unknown", f"{data.get('ServiceName')} -> {data.get('ImagePath')}"
    if eid == 7040:
        return (
            event.sid or "unknown",
            f"{data.get('DisplayName', 'param1', default='?')}: {data.get('PreviousStartType', 'param2', default='?')} -> {data.get('StartType', 'param3', default='?')}",
        )
    if event.channel == "defender":
        return data.get(
            "Detection User", default="unknown"
        ), f"{data.get('Threat Name', default='?')} in {(data.get('Path') or '?')[:90]}"
    if eid == 4:
        return "Sysmon", data.get("State", default="?")
    if eid == 16:
        return "Sysmon", data.get("ConfigurationFileHash", default="configuration changed")
    if eid in {19, 20, 21}:
        return data.get("User", default="unknown").strip(' "'), " ".join(
            part
            for part in (
                data.get("Name"),
                data.get("Type"),
                data.get("Destination") or data.get("Query") or data.get("Consumer"),
            )
            if part
        ).strip(' "')[:120]
    if eid == 25:
        return data.get(
            "SourceImage", default="?"
        ), f"{data.get('Type', default='tampering')} against {data.get('TargetImage', default='?')}"
    return event.actor, event.text()[:140]


def timeline(ctx: Context) -> list[Entry]:
    """Notable events in time order: the things worth reading even when no rule fired."""
    entries: list[Entry] = []
    for (channel, eid), events in ctx.index.items():
        known = NOTABLE.get((channel, eid))
        if not known:
            continue
        what, attack = known
        for event in events:
            who, detail = _detail(event)
            entries.append(Entry(event.time, event.host, event.label, what, who, detail, attack, event.ref))
    entries.sort(key=lambda entry: entry.time)
    return entries


def source_of(event: Event) -> str:
    address = event.get("IpAddress")
    return address or event.get("WorkstationName") or "(local)"


def logon_table(ctx: Context) -> list[LogonRow]:
    """Successful logons grouped by account, logon type and source, with the failures next to them."""
    failures = Counter((event.account, event.logon_type, source_of(event)) for event in ctx.select("security", 4625))
    rows: list[LogonRow] = []
    grouped = group(ctx.select("security", 4624), lambda event: (event.account, event.logon_type, source_of(event)))
    for (account, logon_type, source), events in grouped.items():
        times = [event.time for event in events]
        rows.append(
            LogonRow(
                account,
                logon_type_name(str(logon_type)),
                source,
                len(events),
                failures.get((account, logon_type, source), 0),
                min(times),
                max(times),
                len({event.host for event in events}),
            )
        )
    rows.sort(key=lambda row: (-row.count, row.account))
    return rows


def overview(ctx: Context) -> dict:
    """Counts for the banner and the report header."""
    return {
        "events": len(ctx.events) + ctx.undated,
        "hosts": sorted({event.host for event in ctx.events}),
        "first": ctx.events[0].time if ctx.events else None,
        "last": ctx.events[-1].time if ctx.events else None,
        "channels": Counter(CHANNELS.get(event.channel, event.channel) for event in ctx.events),
        "ids": Counter(event.label for event in ctx.events),
        "undated": ctx.undated,
    }

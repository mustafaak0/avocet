"""Platform detections and threat intelligence: what Defender found, and the indicators you brought."""

from __future__ import annotations

from collections import Counter

from avocet.analytics.base import Context, analyzer, group, make, route, rule, timed
from avocet.analytics.commands import norm, parse_hashes
from avocet.ioc import IndicatorSet
from avocet.model import Event
from avocet.util import listing

DEFENDER_DETECTION = rule(
    "A1801",
    "Defender malware detection",
    "high",
    "detections",
    "Microsoft Defender detected a threat (1116) and recorded what it did about it (1117).",
    "Start from the detection, not from the rule: the threat name, the file and the process are in the "
    "evidence. A 'Severe' threat is critical. Check the action: quarantined is containment, allowed or "
    "'no action' means it ran.",
    (),
    "Test files and security tooling (the EICAR string, assessment frameworks such as Atomic Red Team) on a "
    "lab host; potentially-unwanted programs that a user installed on purpose.",
    ("Microsoft Defender 1116", "Microsoft Defender 1117"),
)
INDICATOR_MATCH = rule(
    "A1802",
    "Indicator match",
    "high",
    "detections",
    "An address, domain or file hash from the indicator file given with --ioc appears in the logs.",
    "The evidence says where the indicator was seen (which log and field) and on which hosts. Correlate with "
    "the other alerts on those hosts for the time window; an address in a failed logon is a scan, the same "
    "address in a successful one is a compromise.",
    ("T1078", "T1071", "T1105"),
    "An indicator that is also infrastructure you use (a CDN, a shared cloud host, a time server); expired "
    "indicators for a host that was cleaned up.",
    ("Security 4624", "Security 4625", "Sysmon 3", "Sysmon 22", "Sysmon 1", "PowerShell 4104"),
)

#: Defender action names are message references in the raw event; these are the certain ones.
ACTION_NAMES = {"%%808": "Clean", "%%809": "Quarantine", "%%810": "Remove", "%%811": "Allow"}
_IP_FIELDS = ("IpAddress", "SourceIp", "DestinationIp", "SourceAddress", "DestAddress", "ClientAddress")
_IP_EVENTS = {
    "security": {4624, 4625, 4648, 4768, 4769, 4771, 4776, 4778, 4779, 5140, 5145, 5156},
    "sysmon": {1, 3, 6, 7, 15, 22},
}


def _detection_id(event: Event) -> str:
    return event.get("Detection ID").strip("{}").lower()


@analyzer
def defender_detections(ctx: Context) -> list:
    alerts = []
    actions = {(_detection_id(event), event.host): event for event in ctx.select("defender", 1117)}
    for (_, _), events in group(ctx.select("defender", 1116), lambda event: (_detection_id(event), event.host)).items():
        first = events[0]
        action = actions.get((_detection_id(first), first.host))
        severe = first.get("Severity Name").lower() in {"severe", "critical"}
        if action is None:
            taken = "no 1117 (action taken) event in the export"
        else:
            name = ACTION_NAMES.get(action.get("Action Name"), action.get("Action Name") or "unknown")
            taken = f"action {action.get('Action ID', default='?')} {name}"
            detail = action.get("Error Description") or action.get("Status Description")
            if detail:
                taken += f": {detail.strip()}"
        alerts.append(
            make(
                DEFENDER_DETECTION,
                host=first.host,
                actor=(first.get("Process Name") or "-")[-60:],
                target=(first.get("Path") or "-")[-80:],
                summary=f"{first.get('Threat Name', default='a threat')} detected ({len(events)} detection(s))",
                severity="critical" if severe else "",
                label=first.get("Threat Name", default=""),
                evidence=[
                    f"threat {first.get('Threat Name', default='?')} - {first.get('Category Name', default='?')}, {first.get('Severity Name', default='?')}",
                    f"file {first.get('Path', default='?')[:160]}",
                    f"process {first.get('Process Name', default='?')[:120]} as {first.get('Detection User', default='?')}",
                    f"source {first.get('Source Name', default='?')} ({first.get('Origin Name', default='?')}); {taken}",
                ],
                **timed(events, 4),
            )
        )
    return alerts


@analyzer
def indicator_matches(ctx: Context) -> list:
    alerts = []
    given = ctx.options.iocs if ctx.options is not None else []
    if not given:
        return alerts
    iocs = given if isinstance(given, IndicatorSet) else IndicatorSet(given)
    hits: dict = {}
    for (channel, eid), events in ctx.index.items():
        allowed = _IP_EVENTS.get(channel)
        if not allowed or eid not in allowed:
            continue
        for event in events:
            for field in _IP_FIELDS:
                address = event.get(field)
                indicator = iocs.match_ip(address) if address else None
                if indicator:
                    hits.setdefault(indicator, []).append((event, field))
            if iocs.hashes and channel == "sysmon":
                for indicator in iocs.match_hashes(parse_hashes(event.get("Hashes"))):
                    hits.setdefault(indicator, []).append((event, "Hashes"))
            name = event.get("QueryName", "DestinationHostname")
            indicator = iocs.match_host(name) if name else None
            if indicator:
                hits.setdefault(indicator, []).append(
                    (event, "QueryName" if event.eid == 22 else "DestinationHostname")
                )
    for command in ctx.commands():
        for indicator in iocs.in_text(command.text):
            hits.setdefault(indicator, []).append((command.event, "command line"))
    for block in ctx.script_blocks():
        for indicator in iocs.in_text(norm(block.text)):
            hits.setdefault(indicator, []).append((block.event, "script block"))
    for indicator in iocs.all:
        where = hits.get(indicator)
        if not where:
            continue
        events = [event for event, _ in where]
        places = Counter(f"{event.label} ({field})" for event, field in where)
        alerts.append(
            make(
                INDICATOR_MATCH,
                host=", ".join(sorted({event.host for event in events})[:4]),
                actor=indicator.value,
                summary=f"{indicator.kind} {indicator.value} seen {len(events)} time(s) on {len({event.host for event in events})} host(s)",
                evidence=[f"seen in: {listing(places, 8)}", route(events), f"as listed: {indicator.raw}"],
                **timed(events, 6),
            )
        )
    return alerts

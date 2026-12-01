"""Event builders for the tests: the shapes Avocet reads, without a log in sight.

Events are built directly as :class:`avocet.model.Event` objects for the rule tests, and as the
XML text of an export for the loader tests. Nothing here needs Windows.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from xml.sax.saxutils import escape

from avocet.analytics import Context, Options, run
from avocet.model import Event

BASE = datetime(2026, 11, 30, 14, 0, 0, tzinfo=timezone.utc)
HOST = "WS01.lab.test"
PROVIDER = {
    "security": "Microsoft-Windows-Security-Auditing",
    "system": "Service Control Manager",
    "sysmon": "Microsoft-Windows-Sysmon",
    "powershell": "Microsoft-Windows-PowerShell",
    "defender": "Microsoft-Windows-Windows Defender",
    "taskscheduler": "Microsoft-Windows-TaskScheduler",
}
CHANNEL_NAME = {
    "security": "Security",
    "system": "System",
    "sysmon": "Microsoft-Windows-Sysmon/Operational",
    "powershell": "Microsoft-Windows-PowerShell/Operational",
    "defender": "Microsoft-Windows-Windows Defender/Operational",
    "taskscheduler": "Microsoft-Windows-TaskScheduler/Operational",
}


def at(seconds: float) -> datetime:
    return BASE + timedelta(seconds=seconds)


def event(
    eid: int, channel: str = "security", offset: float = 0, host: str = HOST, values: list[str] | None = None, **fields
) -> Event:
    """An event ``offset`` seconds after BASE. Field names may contain spaces via a dict: ``**{"Old Value": "1"}``."""
    data = {name: str(value) for name, value in fields.items()}
    if values is None:
        values = list(data.values())
    return Event(
        at(offset),
        eid,
        channel,
        host,
        PROVIDER.get(channel, ""),
        data,
        values,
        "security.xml",
        int(offset),
        str(1000 + int(offset)),
        "",
        "",
        "named",
    )


def analyze(events: list[Event], **thresholds):
    """Run every analyzer; a test fails if any analyzer raised."""
    context = Context(events, Options(**thresholds))
    alerts = run(context)
    assert not context.notes, f"an analyzer failed: {context.notes}"
    return alerts


def fired(events: list[Event], **thresholds) -> set[str]:
    return {alert.rule for alert in analyze(events, **thresholds)}


def only(events: list[Event], **thresholds):
    """The single alert the events produce, asserting there is exactly one."""
    alerts = analyze(events, **thresholds)
    assert len(alerts) == 1, f"expected one alert, got {[alert.rule for alert in alerts]}"
    return alerts[0]


def pick(events: list[Event], rule_id: str, **thresholds):
    """The one alert of rule ``rule_id`` that the events produce, whatever else they produce."""
    alerts = analyze(events, **thresholds)
    mine = [alert for alert in alerts if alert.rule == rule_id]
    assert len(mine) == 1, f"expected one {rule_id} alert, got {[alert.rule for alert in alerts]}"
    return mine[0]


# --- XML of an export -----------------------------------------------------------------------------


def xml_event(
    eid: int,
    channel: str = "security",
    offset: float = 0,
    host: str = HOST,
    named: dict | None = None,
    unnamed: list[str] | None = None,
    record: int | None = None,
    sid: str = "",
    process: str = "",
    message: str = "",
    provider: str | None = None,
    time: str | None = None,
) -> str:
    """One ``<Event>`` element as Event Viewer, wevtutil and ToXml() write it."""
    named = named or {}
    unnamed = unnamed or []
    items = "".join(f'<Data Name="{escape(name)}">{escape(str(value))}</Data>' for name, value in named.items())
    items += "".join(f"<Data>{escape(str(value))}</Data>" for value in unnamed)
    system = (
        f'<System><Provider Name="{escape(provider or PROVIDER.get(channel, "Microsoft-Windows-Security-Auditing"))}"/>'
        f"<EventID>{eid}</EventID><Version>2</Version><Level>0</Level>"
        f'<TimeCreated SystemTime="{time or at(offset).strftime("%Y-%m-%dT%H:%M:%S.1234567Z")}"/>'
        f"<EventRecordID>{record if record is not None else 5000 + int(offset)}</EventRecordID>"
        f'<Correlation ActivityID="{{00000000-0000-0000-0000-000000000000}}"/>'
        + (f'<Execution ProcessID="{escape(process)}"/>' if process else "")
        + f"<Channel>{escape(CHANNEL_NAME.get(channel, channel))}</Channel>"
        + (f"<Computer>{escape(host)}</Computer>" if host else "")
        + (f'<Security UserID="{escape(sid)}"/>' if sid else "")
        + "</System>"
    )
    rendering = f"<RenderingInfo><Message>{escape(message)}</Message></RenderingInfo>" if message else ""
    return f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">{system}<EventData>{items}</EventData>{rendering}</Event>'


def wevtutil_output(*events: str) -> str:
    """What ``wevtutil qe /f:xml`` prints: the events back to back, with nothing between them."""
    return "".join(events)


def event_viewer_export(*events: str) -> str:
    """What Event Viewer's 'Save All Events As' writes."""
    return '<?xml version="1.0" encoding="utf-8" standalone="yes"?>\n<Events>' + "".join(events) + "</Events>"

"""Defense rules: logs cleared, audit policy changed, security tooling stopped, recovery inhibited.

Windows writes the service-control and Defender parameter text in the host's language, so the
rules that read those match on service *names* and product names, and only use state words where
no language-independent signal exists.
"""

from __future__ import annotations

import re
from collections import Counter

from avocet.analytics.base import Context, analyzer, group, make, route, rule, timed
from avocet.analytics.commands import (
    DEFENSE_CMD,
    FIREWALL,
    RECOVERY_INHIBIT,
    basename,
    command_alerts,
    describe_commands,
    first_match,
    table,
)
from avocet.util import listing

AUDIT_CLEARED = rule(
    "A1501",
    "Audit log cleared",
    "high",
    "defense",
    "The Security log (or another audit log) was cleared.",
    "The first event of a freshly cleared log is the clear itself, so the identity is in the evidence. A "
    "cleared audit log is almost always an intruder covering tracks; administrators use retention, not clearing.",
    ("T1070.001",),
    "An administrator clearing the log by hand before or after a test; a disk-full 'overwrite' policy misread "
    "as a clear (it does not produce 1102).",
    ("Security 1102",),
)
LOG_CLEARED = rule(
    "A1502",
    "Event log cleared",
    "medium",
    "defense",
    "A log was cleared: the Event Log service recorded which one (System log, event 104).",
    "The log name is in the evidence when the host recorded it (older hosts did not). A security-related log "
    "(Sysmon, PowerShell, Task Scheduler, Defender) is reported as high.",
    ("T1070.001",),
    "Maintenance scripts that clear Application or Setup logs to save space.",
    ("System 104",),
)
AUDIT_POLICY = rule(
    "A1503",
    "Audit policy changed",
    "medium",
    "defense",
    "A system audit policy was changed: a category or subcategory switched on or off.",
    "Switching auditing off is how an intruder blinds the logs before doing something noisy. The evidence "
    "shows the category codes; compare them with the policy the host should have.",
    ("T1562.002",),
    "Group Policy refreshes after a policy change, hardening scripts, baseline configuration tools.",
    ("Security 4719",),
)
TOOLING = rule(
    "A1504",
    "Security tooling stopped or altered",
    "high",
    "defense",
    "A security product's service stopped, crashed or was reconfigured, a protection or logging setting was written to the registry, or a command switched one off.",
    "The label says which. Defender or Sysmon stopping for no reason on one host is a compromise signal; on "
    "every host at once it is a deployment problem. Check the subject and the process that did it.",
    ("T1562.001", "T1489", "T1562.010"),
    "Product upgrades restart their own services; policy engines rewrite Defender keys (Defender's own "
    "processes are excluded); administrators stopping a product for troubleshooting.",
    ("System 7036", "System 7040", "System 7034", "Sysmon 4", "Sysmon 16", "Sysmon 13", "Security 4688", "Sysmon 1"),
)
DEFENDER_OFF = rule(
    "A1505",
    "Defender protection disabled",
    "high",
    "defense",
    "Microsoft Defender reported that one of its protections was switched off (5001, 5004, 5010, 5012).",
    "Check who changed it: a Group Policy refresh shows up as SYSTEM, a tampering attempt shows a user and "
    "usually a command line (A1504). Turn the protection back on and look at what happened while it was off.",
    ("T1562.001",),
    "A third-party antivirus taking over (Defender disables itself when another product registers), a "
    "policy that disables a module on servers by design.",
    ("Microsoft Defender 5001", "Microsoft Defender 5004", "Microsoft Defender 5010", "Microsoft Defender 5012"),
)
DEFENDER_CONFIG = rule(
    "A1506",
    "Defender exclusion or protection setting changed",
    "high",
    "defense",
    "Defender's configuration changed (5007) and the change touched an exclusion list or a protection switch.",
    "An exclusion added by hand is the classic way to make a payload invisible to the antivirus. The evidence "
    "shows the setting and the old and new values; policy refreshes change other keys and are not reported.",
    ("T1562.001",),
    "Management tools that deploy exclusions for a application's working folder; a policy refresh that "
    "rewrites the same value.",
    ("Microsoft Defender 5007",),
)
RECOVERY = rule(
    "A1507",
    "System recovery inhibited",
    "high",
    "defense",
    "A command deleted or shrank the shadow copies, deleted the backup catalog, or switched off recovery options.",
    "This is the step ransomware takes before encrypting. If it is in the logs, work on the assumption that "
    "encryption follows within minutes: isolate the host now and look for what ran it.",
    ("T1490",),
    "Backup software resizing the shadow storage, administrators deleting a stale shadow copy by hand.",
    ("Security 4688", "Sysmon 1", "Task Scheduler 200", "Sysmon 20"),
)
FIREWALL_RULE = rule(
    "A1508",
    "Firewall weakened or port proxy added",
    "medium",
    "defense",
    "A command switched the Windows Firewall off, disabled a profile, or added a port proxy; or the port-proxy registry key was written.",
    "A port proxy (netsh interface portproxy) is a common way to tunnel RDP or SMB through a compromised "
    "host. The Firewall being switched off on a server is exposure; on a workstation it is often a vendor's "
    "installer taking a shortcut.",
    ("T1562.004", "T1090.001"),
    "Installers and game platforms that disable the Firewall, network administrators adding a documented "
    "port forward on a gateway host.",
    ("Security 4688", "Sysmon 1", "Task Scheduler 200", "Sysmon 13"),
)

PRODUCT = re.compile(
    r"defender|sysmon|windows event log|\bsense\b|antivir|anti-vir|antimalware|vir[uü]sten|вирус|crowdstrike|falcon|carbon ?black|"
    r"cylance|sentinel|mcafee|trellix|symantec|norton|trend ?micro|sophos|kaspersky|eset\b|bitdefender|panda|"
    r"f-secure|withsecure|tanium|cortex|cybereason|qualys|rapid ?7|\bedr\b|endpoint protection",
    re.I,
)
#: "stopped" in the languages the Service Control Manager is most often seen writing.
STOPPED = re.compile(r"stop|durd|arr[êe]t|arrestat|detenid|detuv|parad|parou|zatrzym|останов|停止|중단|beendet", re.I)
_DISABLED = re.compile(
    r"disabled|devre d[ıi]ş|d[ée]sactiv|deaktiviert|disabilitat|deshabilitad|отключен|已禁用|사용 안 함", re.I
)
_SECURITY_LOG = re.compile(r"security|sysmon|powershell|defender|task|wmi", re.I)
_SENSITIVE = re.compile(
    r"exclusions\\(paths|extensions|processes)|disablerealtimemonitoring|disableantispyware|disableantivirus|"
    r"disableioavprotection|disablebehaviormonitoring|disablescriptscanning|disableblockatfirstseen|mapsreporting|"
    r"submitsamplesconsent|disablearchivemailscanning|disableremovabledrivescanning",
    re.I,
)
_TAMPER_REGISTRY = table(
    (
        r"\\software\\(wow6432node\\)?(policies\\)?microsoft\\windows\\powershell\\(scriptblocklogging|modulelogging|transcription)\\enable[a-z]*$",
        "PowerShell logging switched off in the registry",
    ),
    (
        r"\\software\\microsoft\\windows\\currentversion\\policies\\system\\amsi\\amsienable$",
        "AMSI switched off in the registry",
    ),
    (r"\\system\\currentcontrolset\\control\\lsa\\(runasppl|lsacfgflags)$", "LSA protection changed in the registry"),
    (
        r"\\system\\currentcontrolset\\control\\securityproviders\\wdigest\\uselogoncredential$",
        "WDigest set to keep cleartext passwords",
    ),
    (
        r"\\software\\microsoft\\windows\\currentversion\\policies\\system\\enablelua$",
        "UAC switched off in the registry",
    ),
    (
        r"\\services\\(windefend|sense|sysmon64|sysmon)\\start$",
        "a security service's start type changed in the registry",
    ),
    (
        r"\\software\\(policies\\)?microsoft\\windows defender\\.{0,60}(disablerealtimemonitoring|disableantispyware|disableantivirus|exclusions\\(paths|extensions|processes))",
        "a Defender setting written to the registry",
    ),
)
#: The value each registry setting must take to mean "protection off". Empty means any write counts.
_OFF_VALUE = {
    "PowerShell logging switched off in the registry": {0},
    "AMSI switched off in the registry": {0},
    "LSA protection changed in the registry": {0},
    "WDigest set to keep cleartext passwords": {1},
    "UAC switched off in the registry": {0},
    "a security service's start type changed in the registry": {4},
}


def dword(text: str) -> int | None:
    found = re.search(r"0x([0-9a-f]+)", text or "")
    return int(found.group(1), 16) if found else None


def _product_event(event) -> bool:
    """True for a Service Control Manager event about a security product (by service key or display name)."""
    return bool(
        PRODUCT.search(event.get("ServiceName", "param4", default=""))
        or PRODUCT.search(event.get("DisplayName", "param1", default=""))
    )


@analyzer
def audit_log_cleared(ctx: Context) -> list:
    alerts = []
    for host, events in group(ctx.select("security", 1102), lambda event: event.host).items():
        who = Counter(event.get("SubjectUserName") or event.sid or "unknown" for event in events)
        alerts.append(
            make(
                AUDIT_CLEARED,
                host=host,
                actor=listing(who, 4),
                summary=f"audit log cleared {len(events)} time(s)",
                evidence=[
                    f"cleared by {listing(who, 4)} {route(events)}",
                    f"process id {listing(Counter(event.process_id for event in events if event.process_id))}",
                ],
                **timed(events, 6),
            )
        )
    return alerts


@analyzer
def event_log_cleared(ctx: Context) -> list:
    alerts = []
    for (host, name), events in group(
        ctx.select("system", 104), lambda event: (event.host, event.get("LogName", default=""))
    ).items():
        security = bool(_SECURITY_LOG.search(name))
        alerts.append(
            make(
                LOG_CLEARED,
                host=host,
                actor=events[0].subject or listing(Counter(event.sid for event in events if event.sid), 4),
                target=name,
                summary=f"the {name or 'event'} log was cleared {len(events)} time(s)",
                severity="high" if security else "",
                label=f"{name} log cleared" if name else "log cleared (name not recorded)",
                evidence=[f"{name or 'a log'} cleared {route(events)}", f"by {events[0].subject or 'unknown'}"],
                **timed(events, 6),
            )
        )
    return alerts


@analyzer
def audit_policy_changed(ctx: Context) -> list:
    alerts = []
    for host, events in group(ctx.select("security", 4719), lambda event: event.host).items():
        lines = []
        for event in events[:6]:
            if event.message:
                lines.append(" ".join(event.message.split())[:160])
            else:
                lines.append(
                    f"category {event.get('CategoryId', default='?')} / subcategory {event.get('SubcategoryId', default='?')} "
                    f"changed to {event.get('AuditPolicyChanges', default='?')} at {event.time:%Y-%m-%d %H:%M:%S}"
                )
        alerts.append(
            make(
                AUDIT_POLICY,
                host=host,
                actor=listing(Counter(event.subject for event in events), 4),
                summary=f"audit policy changed {len(events)} time(s)",
                evidence=[
                    *lines,
                    "category numbers are the host's own; the rendered message names them when the export kept it",
                ],
                **timed(events, 6),
            )
        )
    return alerts


@analyzer
def security_tooling(ctx: Context) -> list:
    alerts = []
    for host, events in group(ctx.select("system", 7036, 7040, 7034), lambda event: event.host).items():
        for event in events:
            if not _product_event(event):
                continue
            name = event.get("ServiceName", "param4", "DisplayName", "param1", default="a security product")
            if event.eid == 7036:
                state = event.get("State", "param2")
                if not STOPPED.search(state):
                    continue
                severity, what = "high", f"{name} stopped"
            elif event.eid == 7040:
                before, after = event.get("PreviousStartType", "param2"), event.get("StartType", "param3")
                severity = "high" if _DISABLED.search(after) else "medium"
                what = f"{name} start type changed from {before} to {after}"
            else:
                severity, what = "medium", f"{name} terminated unexpectedly"
            alerts.append(
                make(
                    TOOLING,
                    host=host,
                    actor=name,
                    summary=what,
                    severity=severity,
                    label=what,
                    evidence=[f"{what} at {event.time:%Y-%m-%d %H:%M:%S}"],
                    refs=[event.ref],
                    first=event.time,
                    last=event.time,
                )
            )
    for host, events in group(ctx.select("sysmon", 4, 16), lambda event: event.host).items():
        for event in events:
            if event.eid == 4 and "stop" in event.get("State").lower():
                what, severity = "Sysmon service stopped", "high"
            elif event.eid == 16:
                what, severity = "Sysmon configuration changed", "medium"
            else:
                continue
            alerts.append(
                make(
                    TOOLING,
                    host=host,
                    summary=what,
                    severity=severity,
                    label=what,
                    evidence=[f"{what} at {event.time:%Y-%m-%d %H:%M:%S}"],
                    refs=[event.ref],
                    first=event.time,
                    last=event.time,
                )
            )
    for (host, _, label), commands in command_alerts(ctx, DEFENSE_CMD).items():
        alerts.append(
            make(
                TOOLING,
                host=host,
                actor=commands[0].image,
                summary=f"{label} ({len(commands)} time(s))",
                label=label,
                evidence=[*describe_commands(commands), f"matched: {label}"],
                **timed([command.event for command in commands]),
            )
        )
    for event in ctx.select("sysmon", 13):
        label = first_match(event.get("TargetObject"), _TAMPER_REGISTRY)
        if not label:
            continue
        expected = _OFF_VALUE.get(label)
        value = dword(event.get("Details"))
        if expected is not None and value not in expected:
            continue
        detail = event.get("Details")
        what = f"{label}: {detail[:60]}"
        alerts.append(
            make(
                TOOLING,
                host=event.host,
                actor=event.get("Image") or "unknown",
                summary=what,
                severity="medium" if label.startswith("a Defender") else "high",
                label=what,
                evidence=[
                    f"{event.get('TargetObject')} = {detail[:80]}",
                    f"written by {event.get('Image') or 'unknown'} as {event.get('User') or 'unknown'}",
                ],
                refs=[event.ref],
                first=event.time,
                last=event.time,
            )
        )
    return alerts


@analyzer
def defender_protection_off(ctx: Context) -> list:
    alerts = []
    for (host, eid), events in group(
        ctx.select("defender", 5001, 5004, 5010, 5012), lambda event: (event.host, event.eid)
    ).items():
        detail = next((event.text()[:160] for event in events if event.text()), "")
        alerts.append(
            make(
                DEFENDER_OFF,
                host=host,
                summary=f"Defender event {eid} x{len(events)}: a protection was switched off",
                evidence=[
                    *([detail] if detail else []),
                    route(events),
                    f"SIDs {listing(Counter(event.sid for event in events if event.sid))}",
                ],
                **timed(events, 4),
            )
        )
    return alerts


@analyzer
def defender_exclusions(ctx: Context) -> list:
    alerts = []
    events = [event for event in ctx.select("defender", 5007) if _SENSITIVE.search(event.text())]
    for (host, setting), items in group(
        events, lambda event: (event.host, _SENSITIVE.search(event.text()).group(0).lower())
    ).items():
        alerts.append(
            make(
                DEFENDER_CONFIG,
                host=host,
                target=setting,
                summary=f"Defender setting {setting} changed ({len(items)} time(s))",
                evidence=[
                    *[event.text()[:200] for event in items[:4]],
                    f"SIDs {listing(Counter(event.sid for event in items if event.sid))}",
                ],
                **timed(items, 4),
            )
        )
    return alerts


@analyzer
def recovery_inhibited(ctx: Context) -> list:
    alerts = []
    for (host, _, label), commands in command_alerts(ctx, RECOVERY_INHIBIT).items():
        alerts.append(
            make(
                RECOVERY,
                host=host,
                actor=commands[0].image,
                summary=f"{label} ({len(commands)} time(s))",
                label=label,
                evidence=[*describe_commands(commands), f"matched: {label}"],
                **timed([command.event for command in commands]),
            )
        )
    return alerts


@analyzer
def firewall_weakened(ctx: Context) -> list:
    alerts = []
    for (host, _, label), commands in command_alerts(ctx, FIREWALL).items():
        alerts.append(
            make(
                FIREWALL_RULE,
                host=host,
                actor=commands[0].image,
                summary=f"{label} ({len(commands)} time(s))",
                label=label,
                evidence=[*describe_commands(commands), f"matched: {label}"],
                **timed([command.event for command in commands]),
            )
        )
    proxies = [
        event for event in ctx.select("sysmon", 13) if "\\services\\portproxy\\" in event.get("TargetObject").lower()
    ]
    for host, events in group(proxies, lambda event: event.host).items():
        alerts.append(
            make(
                FIREWALL_RULE,
                host=host,
                target="PortProxy",
                summary=f"a port proxy entry written ({len(events)} time(s))",
                label="a port proxy added",
                evidence=[
                    *[
                        f"{event.get('TargetObject').rsplit(chr(92), 1)[-1]} -> {event.get('Details')}"
                        for event in events[:4]
                    ],
                    f"written by {listing(Counter(basename(event.get('Image')) for event in events if event.get('Image')))}",
                ],
                **timed(events, 4),
            )
        )
    return alerts

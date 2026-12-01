"""Credential-access rules: what touched LSASS, what saved a credential hive, what harvested stores."""

from __future__ import annotations

import re
from collections import Counter

from avocet.analytics.base import Context, analyzer, group, make, route, rule, timed
from avocet.analytics.commands import (
    CRED_STORE,
    LSASS_DUMP,
    SCRIPT_CREDENTIAL,
    STORE_DUMP,
    basename,
    command_alerts,
    describe_commands,
    matches,
    norm,
)
from avocet.model import hex_int, is_machine_account
from avocet.util import listing

#: Processes that open LSASS in the course of ordinary Windows operation.
LSASS_READERS = frozenset(
    {
        "csrss.exe",
        "lsass.exe",
        "lsaiso.exe",
        "msmpeng.exe",
        "nissrv.exe",
        "smss.exe",
        "wininit.exe",
        "services.exe",
        "svchost.exe",
    }
)
#: Programs whose whole purpose is a memory dump.
DUMPERS = frozenset(
    {"procdump.exe", "procdump64.exe", "dumpert.exe", "nanodump.exe", "taskmgr.exe", "rundll32.exe", "mimikatz.exe"}
)
ACCESS = (
    (0x0001, "TERMINATE"),
    (0x0002, "CREATE_THREAD"),
    (0x0008, "VM_OPERATION"),
    (0x0010, "VM_READ"),
    (0x0020, "VM_WRITE"),
    (0x0040, "DUP_HANDLE"),
    (0x0080, "CREATE_PROCESS"),
    (0x0100, "SET_QUOTA"),
    (0x0200, "SET_INFORMATION"),
    (0x0400, "QUERY_INFORMATION"),
    (0x0800, "SUSPEND_RESUME"),
    (0x1000, "QUERY_LIMITED_INFORMATION"),
    (0x1FFFFF, "ALL_ACCESS"),
)

LSASS_HANDLE = rule(
    "A1201",
    "Handle to LSASS requested",
    "high",
    "credential-access",
    "A process outside the Windows core asked for a handle to lsass.exe with permission to read its memory.",
    "Needs 'Audit Kernel Object' plus a SACL on lsass.exe, so when it fires the evidence is strong. Collect the "
    "process named, check its path and signature, and look for the dump file it wrote (Sysmon 11 if present).",
    ("T1003.001",),
    "Security products and management agents that are not in the allow-list; the rule names the process so a "
    "known agent can be dismissed.",
    ("Security 4656", "Security 4663"),
)
LSASS_ACCESS = rule(
    "A1202",
    "Process accessed LSASS",
    "high",
    "credential-access",
    "A process outside the Windows core opened lsass.exe (Sysmon 10), with the access rights it asked for.",
    "The access mask says what it could do: VM_READ means credentials could be read. The label names the known "
    "dumping tools. Check the source image path and signature, then hunt for the file it wrote.",
    ("T1003.001",),
    "AV and EDR agents, IT management suites, backup and monitoring software; the allow-list covers the Windows "
    "core and Defender only.",
    ("Sysmon 10",),
)
LSASS_DUMP_CMD = rule(
    "A1203",
    "LSASS memory dumping command",
    "critical",
    "credential-access",
    "A command line that dumps LSASS memory or runs a credential-dumping tool.",
    "Treat the host as compromised: every credential in memory is in the attacker's hands. Isolate the host, "
    "find the dump file, and reset credentials for the accounts that were logged on.",
    ("T1003.001",),
    "An administrator running procdump or Task Manager against lsass to troubleshoot; the label says when the "
    "source looks like an admin tool rather than an attack.",
    ("Security 4688", "Sysmon 1", "Task Scheduler 200", "Sysmon 20"),
)
STORE_DUMP_CMD = rule(
    "A1204",
    "SAM, LSA and NTDS dumping",
    "high",
    "credential-access",
    "A command line that saves the SAM, SECURITY or SYSTEM hives, runs ntdsutil or esentutl, or creates a shadow copy.",
    "On a workstation this yields local account hashes; on a domain controller, every hash in the domain. The "
    "shadow-copy commands alone are reported as medium: backup software runs them too.",
    ("T1003.002", "T1003.003", "T1003.004"),
    "Backup agents creating shadow copies; administrators running ntdsutil to inspect the database.",
    ("Security 4688", "Sysmon 1", "Task Scheduler 200", "Sysmon 20"),
)
SCRIPT_CRED = rule(
    "A1205",
    "Credential-theft script content",
    "high",
    "credential-access",
    "A PowerShell script block that dumps credentials or harvests password stores.",
    "Script-block logging keeps the text, so the evidence quotes it. Establish what it reached (LSASS, the "
    "vault, a browser) and reset what it could have taken.",
    ("T1003", "T1555"),
    "Security testing on a lab host, an administrator running a credential-audit script.",
    ("PowerShell 4104",),
)
CRED_STORE_CMD = rule(
    "A1206",
    "Credential store access",
    "medium",
    "credential-access",
    "A command line that lists saved credentials, the vault or a browser's stored logins.",
    "Reading the Credential Manager and the vault yields other accounts' secrets without touching LSASS. "
    "Check who ran it and what they did with the result.",
    ("T1555",),
    "Helpdesk scripts that list saved RDP credentials; password managers' own importers.",
    ("Security 4688", "Sysmon 1", "Task Scheduler 200"),
)


REPLICA = rule(
    "A1207",
    "Directory replication rights used",
    "critical",
    "credential-access",
    "An account exercised the directory replication rights (DS-Replication-Get-Changes and Get-Changes-All, 4662), which is how DCSync pulls every password hash from a domain controller.",
    "Only domain controllers replicate. An administrator account doing it from anywhere else is DCSync: "
    "assume every credential in the domain is in the attacker's hands. Rotate krbtgt twice, then the "
    "privileged accounts first.",
    ("T1003.003",),
    "Domain controllers replicating with each other (computer accounts and SYSTEM are skipped); backup "
    "software that uses the replication APIs under an administrator account.",
    ("Security 4662",),
)

_GET_CHANGES = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"  # DS-Replication-Get-Changes
_GET_ALL = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"  # DS-Replication-Get-Changes-All


def access_name(text: str) -> str:
    mask = hex_int(text)
    if not mask:
        return text or "-"
    if mask & 0x1FFFFF == 0x1FFFFF:
        return f"{text} (ALL_ACCESS)"
    names = [name for bit, name in ACCESS if bit & mask and bit != 0x1FFFFF]
    return f"{text} ({', '.join(names) or 'no standard rights'})"


@analyzer
def lsass_handle(ctx: Context) -> list:
    alerts = []
    events = [
        event
        for event in ctx.select("security", 4656, 4663)
        if event.get("ObjectName").lower().endswith("lsass.exe") and event.get("ProcessName")
    ]
    for (host, process), items in group(events, lambda event: (event.host, event.get("ProcessName").lower())).items():
        if basename(process) in LSASS_READERS:
            continue
        alerts.append(
            make(
                LSASS_HANDLE,
                host=host,
                actor=process,
                summary=f"{basename(process)} requested a handle to lsass.exe ({len(items)} time(s))",
                evidence=[
                    f"process {process}",
                    f"access: {listing(Counter(access_name(event.get('AccessMask')) for event in items))}",
                    f"by {listing(Counter(event.subject_user for event in items if event.subject_user))}",
                    f"{len(items)} request(s) {route(items)}",
                ],
                **timed(items),
            )
        )
    return alerts


@analyzer
def lsass_access(ctx: Context) -> list:
    alerts = []
    events = [event for event in ctx.select("sysmon", 10) if event.get("TargetImage").lower().endswith("lsass.exe")]
    for (host, source), items in group(events, lambda event: (event.host, event.get("SourceImage").lower())).items():
        name = basename(source)
        if name in LSASS_READERS:
            continue
        reading = [event for event in items if hex_int(event.get("GrantedAccess")) & 0x0010]
        if name in DUMPERS:
            label, severity = f"credential dumping with {name}", "critical"
        elif reading:
            label, severity = "LSASS memory read", "high"
        else:
            label, severity = "handle to LSASS opened", "medium"
        trace = next((event.get("CallTrace") for event in items if event.get("CallTrace")), "")
        alerts.append(
            make(
                LSASS_ACCESS,
                host=host,
                actor=source,
                summary=f"{name} opened a handle to lsass.exe ({len(items)} time(s))",
                label=label,
                severity=severity,
                evidence=[
                    f"source {source or '(not recorded)'}",
                    f"granted access: {listing(Counter(access_name(event.get('GrantedAccess')) for event in items))}",
                    f"by {listing(Counter(event.get('SourceUser') for event in items if event.get('SourceUser')))}",
                    *([f"call trace starts {listing(trace.split('|')[:3], 3)}"] if trace else []),
                ],
                **timed(items),
            )
        )
    return alerts


@analyzer
def lsass_dump_commands(ctx: Context) -> list:
    alerts = []
    for (host, _name, label), commands in command_alerts(ctx, LSASS_DUMP).items():
        first = commands[0]
        alerts.append(
            make(
                LSASS_DUMP_CMD,
                host=host,
                actor=first.image,
                summary=f"{label} run on {host} ({len(commands)} time(s))",
                evidence=[
                    *describe_commands(commands),
                    f"matched: {label}",
                ],
                **timed([command.event for command in commands]),
            )
        )
    return alerts


@analyzer
def store_dump_commands(ctx: Context) -> list:
    alerts = []
    for (host, _name, label), commands in command_alerts(ctx, STORE_DUMP).items():
        alerts.append(
            make(
                STORE_DUMP_CMD,
                host=host,
                actor=commands[0].image,
                summary=f"{label} on {host} ({len(commands)} time(s))",
                severity="medium" if label == "shadow copy created" else "",
                evidence=[*describe_commands(commands), f"matched: {label}"],
                **timed([command.event for command in commands]),
            )
        )
    return alerts


def _excerpt(text: str, pattern: re.Pattern, width: int = 140) -> str:
    found = pattern.search(text)
    if not found:
        return text[:width]
    start = max(0, found.start() - width // 3)
    return (
        ("..." if start else "")
        + text[start : start + width].replace("\n", " ")
        + ("..." if start + width < len(text) else "")
    )


@analyzer
def script_credential_content(ctx: Context) -> list:
    alerts = []
    for block in ctx.script_blocks():
        text = norm(block.text)
        labels = [label for label in matches(text, SCRIPT_CREDENTIAL) if label]
        if not labels:
            continue
        pattern = next(pattern for pattern, label in SCRIPT_CREDENTIAL if label == labels[0])
        alerts.append(
            make(
                SCRIPT_CRED,
                host=block.computer,
                actor=block.path or "script block",
                summary=f"a script block containing {labels[0]} ({len(block.text):,} characters)",
                evidence=[
                    f"matched: {', '.join(dict.fromkeys(labels))}",
                    f"excerpt: {_excerpt(text, pattern)}",
                    f"{block.parts} part(s), logged at {block.time:%Y-%m-%d %H:%M:%S}",
                ],
                refs=[block.ref],
                first=block.time,
                last=block.time,
            )
        )
    return alerts


@analyzer
def credential_store_commands(ctx: Context) -> list:
    alerts = []
    for (host, _name, label), commands in command_alerts(ctx, CRED_STORE).items():
        alerts.append(
            make(
                CRED_STORE_CMD,
                host=host,
                actor=commands[0].image,
                summary=f"{label} run on {host} ({len(commands)} time(s))",
                evidence=[*describe_commands(commands), f"matched: {label}"],
                **timed([command.event for command in commands]),
            )
        )
    return alerts


@analyzer
def directory_replication(ctx: Context) -> list:
    alerts = []
    events = [
        event
        for event in ctx.select("security", 4662)
        if (_GET_CHANGES in event.get("Properties").lower() or _GET_ALL in event.get("Properties").lower())
        and event.subject_user
        and not is_machine_account(event.subject_user)
        and event.subject_user.lower() != "system"
    ]
    for (host, _account), items in group(events, lambda event: (event.host, event.subject.lower())).items():
        full = any(_GET_ALL in event.get("Properties").lower() for event in items)
        alerts.append(
            make(
                REPLICA,
                host=host,
                actor=items[0].subject,
                summary=f"{items[0].subject} used directory replication rights ({len(items)} request(s))",
                severity="critical" if full else "medium",
                label="" if full else "without the Get-Changes-All right",
                evidence=[
                    f"object {items[0].get('ObjectName')}",
                    f"{sum(_GET_ALL in event.get('Properties').lower() for event in items)} with Get-Changes-All, {len(items)} in total",
                    route(items),
                ],
                **timed(items, 6),
            )
        )
    return alerts

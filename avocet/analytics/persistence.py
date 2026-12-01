"""Persistence and account rules: services, tasks, autostart keys, hijacked execution paths, WMI, accounts."""

from __future__ import annotations

import re
from collections import Counter
from html import unescape
from itertools import zip_longest

from avocet.analytics.base import Context, analyzer, group, make, route, rule, timed, well_known
from avocet.analytics.commands import (
    DEFENSE_CMD,
    DOWNLOAD,
    ENCODED,
    FIREWALL,
    INTERPRETERS,
    LOLBIN,
    LSASS_DUMP,
    PS_CRADLE,
    RECOVERY_INHIBIT,
    SHELL_PIPE,
    STORE_DUMP,
    basename,
    first_match,
    is_writable_path,
    matches,
    norm,
    table,
)
from avocet.util import listing

SERVICE_INSTALLED = rule(
    "A1401",
    "Service installed",
    "info",
    "persistence",
    "A service was registered on the host (one alert per host, every service listed as evidence).",
    "Read the image paths. Software installs add services all day; a path in a user-writable folder, a network "
    "share or a script interpreter is called out separately by A1402.",
    ("T1543.003",),
    "Every installer, every driver update, every agent deployment.",
    ("System 7045",),
)
SERVICE_SUSPICIOUS = rule(
    "A1402",
    "Service from a writable, remote or scripted path",
    "high",
    "persistence",
    "A service whose image path is in a user-writable directory, on a network share, or starts a script interpreter.",
    "Nothing legitimate installs a service from a user profile or a share. Treat it as persistence: take the "
    "binary, its hash and signature, and find what created the service (the subject of the 7045 event).",
    ("T1543.003",),
    "PsExec's own service (PSEXESVC, reported as such); deployment tools that copy binaries to ProgramData and "
    "register them; hardware tools that load a driver from a random path under ProgramData (CPU-Z does this on "
    "every start); a few installers that start cmd.exe from a wrapper.",
    ("System 7045",),
)
TASK_REGISTERED = rule(
    "A1403",
    "Scheduled task registered",
    "info",
    "persistence",
    "A task was registered or updated on the host (one alert per host, the task paths listed as evidence).",
    "Tasks outside \\Microsoft\\ are the ones to read. Actions with encoded commands, downloads or user-writable "
    "programs are called out separately by A1404.",
    ("T1053.005",),
    "Windows maintenance tasks, software updaters, backup and monitoring agents.",
    ("Security 4698", "Security 4702", "Task Scheduler 106", "Task Scheduler 140"),
)
TASK_SUSPICIOUS = rule(
    "A1404",
    "Scheduled task with a suspicious action",
    "high",
    "persistence",
    "A task whose action runs an encoded or downloading command, a credential tool, a LOLBin, or a program in a writable directory.",
    "The task's command is the evidence. Read it, find the binary it runs, and remove the task as part of "
    "containment; the subject shows who registered it.",
    ("T1053.005",),
    "Administrative tasks that run PowerShell scripts (reported as medium, 'starts a script interpreter'); "
    "deployment tools downloading their payload on a schedule.",
    (
        "Security 4698",
        "Security 4702",
        "Task Scheduler 106",
        "Task Scheduler 140",
        "Task Scheduler 200",
        "Task Scheduler 129",
    ),
)
AUTOSTART = rule(
    "A1405",
    "Autostart entry written",
    "low",
    "persistence",
    "A Run (or RunOnce) registry value was set, or a file appeared in a Startup folder.",
    "The value says what runs at every logon. A program in a writable directory, a script interpreter, or an "
    "encoded command raises it to medium. Installers write these constantly; the label helps dismiss those.",
    ("T1547.001",),
    "Application updaters, chat and sync clients, device drivers' helper programs.",
    ("Sysmon 12", "Sysmon 13", "Sysmon 11"),
)
HIJACK_PATH = rule(
    "A1406",
    "Hijacked execution path written",
    "high",
    "persistence",
    "A registry value that redirects a Windows program was written: an IFEO debugger, Winlogon's Shell, AppInit DLLs, a ServiceDll, a COM class server, a file association.",
    "These are the classical back-door and privilege-escalation switches. The label names the mechanism and the "
    "program it affects; an accessibility binary (sethc, utilman, osk) means a backdoor that works at the "
    "logon screen. Revert the value and hunt for what wrote it.",
    ("T1546.012", "T1546.008", "T1546.010", "T1546.009", "T1547.004", "T1543.003", "T1546.015", "T1546.001"),
    "Application shims and compatibility fixes that set GlobalFlag on their own binaries; COM registrations "
    "by installers (reported as medium); printers and accessibility tools configuring their own keys.",
    ("Sysmon 12", "Sysmon 13"),
)
WMI_SUBSCRIPTION = rule(
    "A1407",
    "WMI subscription created",
    "high",
    "persistence",
    "A WMI filter, consumer or binding was created: an event that will later run a program or a script.",
    "WMI subscriptions survive reboots and live in a place few administrators look. The evidence shows the "
    "trigger and what it runs. Remove the subscription and hunt for the process that created it.",
    ("T1546.003",),
    "Management agents and some software (SCCM clients, monitoring tools) create their own; the consumer's "
    "command line tells whether it is a known vendor's.",
    ("Sysmon 19", "Sysmon 20", "Sysmon 21"),
)
ACCOUNT_CREATED = rule(
    "A1408",
    "Account created",
    "low",
    "persistence",
    "A local or domain account was created.",
    "Who created it, and what happened to it next: the label says when it was added to a privileged group or "
    "used to log on. A name ending in '$' is a computer-account lookalike and is reported as high.",
    ("T1136",),
    "Provisioning by IT staff or a join-domain tool; installer-created service accounts.",
    ("Security 4720",),
)
PRIV_GROUP = rule(
    "A1409",
    "Account added to a privileged group",
    "medium",
    "persistence",
    "An account was added to a built-in group with more rights than a normal user: Administrators, Domain Admins, Backup Operators and the like.",
    "Check who added whom and whether a change ticket exists. Tier-zero groups (Domain Admins, Enterprise "
    "Admins) and freshly created accounts are reported as high.",
    ("T1098", "T1078.002"),
    "Helpdesk workflows, group-managed service accounts, delegation set up during a project.",
    ("Security 4728", "Security 4732", "Security 4756"),
)
ACCOUNT_CHANGED = rule(
    "A1410",
    "Account deleted, disabled or reset",
    "medium",
    "persistence",
    "An account was deleted, disabled, re-enabled, or had its password reset by someone else.",
    "Deletion and reset are how an intruder locks the real owner out, or keeps access after the password is "
    "changed. A krbtgt password reset outside a documented rotation is a domain-wide emergency.",
    ("T1531", "T1098"),
    "Offboarding scripts, service-account rotation, the system managing its own default accounts (skipped).",
    ("Security 4722", "Security 4724", "Security 4725", "Security 4726"),
)
SID_HISTORY = rule(
    "A1411",
    "SID History added to an account",
    "high",
    "persistence",
    "A SID from another domain or account was placed in an account's SID History.",
    "SID History lets one account carry the rights of another; added by hand it is privilege escalation. "
    "Account migration tools do it in bulk during a domain restructure; anything else is an incident.",
    ("T1134.005",),
    "Domain migration tools (ADMT) during a restructuring.",
    ("Security 4746", "Security 4765", "Security 4766"),
)
GPO_LINK = rule(
    "A1412",
    "GPO link modified",
    "medium",
    "persistence",
    "A Group Policy object was linked to or unlinked from an organizational unit (Directory Service auditing).",
    "A GPO linked to an OU applies to every account and computer under it: scripts, rights, startup programs. "
    "Check the GPO's content and the subject; GPO edits by anyone but the change team deserve a question.",
    ("T1484.001",),
    "Group Policy management by the AD team, delegation tools, disaster-recovery procedures.",
    ("Security 5136", "Security 5137", "Security 5141"),
)
SAM_WRITE = rule(
    "A1413",
    "Account database written",
    "high",
    "persistence",
    "A process wrote to the local account database through the registry: a new account name, a password hash or account data.",
    "lsass.exe writes the SAM whenever an account is created or changed through the normal APIs; match each "
    "name with a 4720 or 4724 in the Security log if you have it (those writes are reported as low). Any "
    "other process writing here is an offline or direct-manipulation tool: compare the names with what the "
    "account tools show.",
    ("T1136.001", "T1003.002"),
    "lsass.exe during normal account administration; offline registry editors and password-reset media used "
    "by administrators; the System process during a domain join or profile migration.",
    ("Sysmon 12", "Sysmon 13"),
)

_AUTOSTART = re.compile(
    r"\\software\\(wow6432node\\)?(policies\\)?microsoft\\windows\\currentversion\\"
    r"(run|runonce|runonceex|runservices|runservicesonce|policies\\explorer\\run|policies\\explorer\\runonce|explorer\\run|explorer\\runonce)(\\[^\\]*)?$",
    re.I,
)
_STARTUP = re.compile(r"\\start menu\\programs\\startup\\[^\\]+$", re.I)
_HIJACK = table(
    (r"\\image file execution options\\([^\\]+)\\debugger$", "Image File Execution Options debugger on {}"),
    (r"\\image file execution options\\([^\\]+)\\globalflag$", "GlobalFlag set on {}"),
    (
        r"\\silentprocessexit\\([^\\]+)\\(monitorprocess|reportprocess|monitorthread)$",
        "SilentProcessExit monitor on {}",
    ),
    (
        r"\\windows nt\\currentversion\\winlogon\\(shell|userinit|taskman|appsetup|ginadll|vmapplet)$",
        "Winlogon {} rewritten",
    ),
    (r"\\windows nt\\currentversion\\windows\\(load|run|appinit_dlls)$", "AppInit value {} rewritten"),
    (r"\\control\\session manager\\appcertdlls$", "AppCert DLL key created"),
    (r"\\services\\([^\\]+)\\servicedll$", "ServiceDll for {} rewritten"),
    (r"\\software\\classes\\[^\\]*clsid\\\{[^}]+\}\\(inprocserver32|localserver32)$", "COM class server rewritten"),
    (
        r"\\software\\classes\\(mscfile|exefile|batfile|cmdfile|htmlfile|http|https)\\shell\\open\\command$",
        "a file association rewritten",
    ),
)
_ACCESSIBILITY = frozenset(
    {"sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe", "displayswitch.exe", "atbroker.exe"}
)
_WMI_FIELDS = ("Name", "Query", "Type", "Destination", "CommandLineTemplate", "ScriptText", "Consumer", "Filter")
_COM_CONTEXT = ("COM class server rewritten", "a file association rewritten")
_COMMAND = re.compile(r"<Command>\s*(?:<!\[CDATA\[)?\s*(.*?)\s*(?:\]\]>)?\s*</Command>", re.S)
_ARGUMENTS = re.compile(r"<Arguments>\s*(?:<!\[CDATA\[)?\s*(.*?)\s*(?:\]\]>)?\s*</Arguments>", re.S)
_CLASSID = re.compile(r"<ClassId>\s*(?:<!\[CDATA\[)?\s*(.*?)\s*(?:\]\]>)?\s*</ClassId>", re.S)
_TASK_SIGNATURES = [*LSASS_DUMP, *STORE_DUMP, *DEFENSE_CMD, *RECOVERY_INHIBIT, *FIREWALL, *LOLBIN, *DOWNLOAD]
PRIVILEGED_GROUPS = frozenset(
    {
        "administrators",
        "domain admins",
        "enterprise admins",
        "schema admins",
        "backup operators",
        "server operators",
        "account operators",
        "print operators",
        "dnsadmins",
        "remote desktop users",
        "hyper-v administrators",
        "remote management users",
        "organization management",
        "key admins",
        "enterprise key admins",
        "replicator",
    }
)
TIER0 = frozenset(
    {
        "domain admins",
        "enterprise admins",
        "schema admins",
        "key admins",
        "enterprise key admins",
        "organization management",
    }
)
_ACTIONS = {4722: "re-enabled", 4724: "had its password reset by another account", 4725: "disabled", 4726: "deleted"}


def is_scm(event) -> bool:
    """True for Service Control Manager events; ids such as 7036 are reused by other providers."""
    provider = event.provider.lower()
    return provider == "service control manager" or (not provider and event.channel == "system")


def task_action(event) -> str:
    """What a task runs: the Command and Arguments out of its XML definition, or the logged action."""
    content = event.get("TaskContent")
    if content:
        commands = _COMMAND.findall(content)
        if commands:
            actions = [
                norm(f"{unescape(command)} {unescape(arguments)}")
                for command, arguments in zip_longest(commands, _ARGUMENTS.findall(content), fillvalue="")
            ]
            class_id = _CLASSID.findall(content)
            return " | ".join(actions) + (f" [COM handler {unescape(class_id[0]).strip()}]" if class_id else "")
    return norm(event.get("Command", "Image", "ActionName"))


@analyzer
def services_installed(ctx: Context) -> list:
    alerts = []
    for host, events in group(
        [event for event in ctx.select("system", 7045) if is_scm(event)], lambda event: event.host
    ).items():
        lines = [
            f"{event.get('ServiceName')} -> {event.get('ImagePath')} ({event.get('StartType')}, {event.get('AccountName')}) at {event.time:%H:%M:%S}"
            for event in events[:8]
        ]
        alerts.append(
            make(
                SERVICE_INSTALLED,
                host=host,
                summary=f"{len(events)} service(s) installed",
                evidence=[
                    *lines,
                    *(["... more"] if len(events) > 8 else []),
                    f"registered by {listing(Counter(event.actor for event in events if event.actor))}",
                ],
                **timed(events, 8),
            )
        )
    return alerts


@analyzer
def suspicious_services(ctx: Context) -> list:
    alerts = []
    for event in ctx.select("system", 7045):
        if not is_scm(event):
            continue
        path = event.get("ImagePath", default="")
        lower = path.lower()
        reasons = list(matches(lower, _TASK_SIGNATURES))
        if path.strip('"').startswith("\\\\"):
            reasons.append("the binary is on a network share")
        if is_writable_path(lower.split(" /")[0].strip('"')):
            reasons.append("the binary is in a user-writable directory")
        if (
            re.search(r"\b(powershell|cmd|wscript|cscript|mshta|rundll32|regsvr32)\.exe\b", lower)
            or "%comspec%" in lower
        ):
            reasons.append("the service starts a script interpreter")
        if "psexesvc" in event.get("ServiceName").lower() or "psexec" in lower:
            reasons.append("this is PsExec's service")
        if not reasons:
            continue
        alerts.append(
            make(
                SERVICE_SUSPICIOUS,
                host=event.host,
                actor=path,
                target=event.get("ServiceName"),
                summary=f"service {event.get('ServiceName')} installed: {reasons[0]}",
                evidence=[
                    f"image path {path}",
                    f"start type {event.get('StartType')}, runs as {event.get('AccountName')}",
                    f"registered by {event.actor or 'unknown'} at {event.time:%Y-%m-%d %H:%M:%S}",
                    f"reasons: {'; '.join(reasons)}",
                ],
                refs=[event.ref],
                first=event.time,
                last=event.time,
            )
        )
    return alerts


def _task_events(ctx: Context) -> list:
    return ctx.select("security", 4698, 4702) + ctx.select("taskscheduler", 106, 140)


@analyzer
def tasks_registered(ctx: Context) -> list:
    alerts = []
    for host, events in group(_task_events(ctx), lambda event: event.host).items():
        names = list(dict.fromkeys(event.get("TaskName") for event in events if event.get("TaskName")))
        own = [name for name in names if not name.lower().startswith("\\microsoft\\")]
        alerts.append(
            make(
                TASK_REGISTERED,
                host=host,
                summary=f"{len(events)} task registration(s), {len(own)} outside \\Microsoft\\",
                label="" if not own else f"tasks outside \\Microsoft\\: {', '.join(own[:3])}",
                evidence=[
                    *[
                        f"{event.get('TaskName')} by {event.actor or 'unknown'} at {event.time:%Y-%m-%d %H:%M:%S}"
                        for event in events[:8]
                    ],
                    *(["... more"] if len(events) > 8 else []),
                ],
                **timed(events, 8),
            )
        )
    return alerts


@analyzer
def suspicious_tasks(ctx: Context) -> list:
    alerts = []
    for event in _task_events(ctx) + ctx.select("taskscheduler", 200, 129):
        action = task_action(event)
        if not action:
            continue
        program = action.split(" ")[0].strip('"').lower()
        labels = matches(action, _TASK_SIGNATURES)
        medium = []
        if ENCODED.search(action):
            labels.append("an encoded PowerShell command")
        if PS_CRADLE.search(action) or SHELL_PIPE.search(action):
            labels.append("a download cradle")
        if is_writable_path(program):
            labels.append(f"a program in a writable directory ({program})")
        if not labels and basename(program) in INTERPRETERS:
            medium.append(f"starts the script interpreter {basename(program)}")
        if not labels and not medium:
            continue
        alerts.append(
            make(
                TASK_SUSPICIOUS,
                host=event.host,
                actor=event.get("TaskName") or action[:60],
                summary=f"task {event.get('TaskName') or '(action)'} runs {action[:100]}",
                severity="medium" if not labels else "",
                label=labels[0] if labels else medium[0],
                evidence=[
                    f"action: {action[:300]}",
                    f"registered by {event.actor or 'unknown'} at {event.time:%Y-%m-%d %H:%M:%S}",
                    f"matched: {'; '.join(labels + medium)}",
                ],
                refs=[event.ref],
                first=event.time,
                last=event.time,
            )
        )
    return alerts


@analyzer
def autostart_entries(ctx: Context) -> list:
    alerts = []
    events = [event for event in ctx.select("sysmon", 12, 13) if _AUTOSTART.search(event.get("TargetObject"))]
    events += [event for event in ctx.select("sysmon", 11) if _STARTUP.search(event.get("TargetFilename"))]
    for (host, target), items in group(
        events, lambda event: (event.host, event.get("TargetObject", "TargetFilename"))
    ).items():
        value = next(
            (event.get("Details") for event in items if event.get("Details") and event.get("Details") != "Binary Data"),
            "",
        )
        lower = value.lower()
        reasons = []
        if is_writable_path(lower.strip('"').split(" /")[0].split(",")[0]):
            reasons.append("a program in a writable directory")
        if re.search(r"\b(powershell|cmd|wscript|cscript|mshta|rundll32)\.exe\b", lower):
            reasons.append("a script interpreter")
        if ENCODED.search(lower):
            reasons.append("an encoded command")
        if re.search(r"https?://", lower):
            reasons.append("a URL")
        alerts.append(
            make(
                AUTOSTART,
                host=host,
                actor=next((event.get("Image") for event in items if event.get("Image")), "unknown"),
                target=target.rsplit(chr(92), 1)[-1],
                summary=f"autostart value {target.rsplit(chr(92), 1)[-1]} = {value[:80]}",
                severity="medium" if reasons else "",
                label=reasons[0] if reasons else "",
                evidence=[
                    f"{target} = {value[:160]}" if value else target,
                    f"written by {listing(Counter(basename(event.get('Image')) for event in items if event.get('Image')))}",
                    *([f"reasons: {'; '.join(reasons)}"] if reasons else []),
                ],
                **timed(items, 4),
            )
        )
    return alerts


@analyzer
def hijacked_paths(ctx: Context) -> list:
    alerts = []
    for event in ctx.select("sysmon", 12, 13):
        target = event.get("TargetObject")
        label = first_match(target, _HIJACK)
        if not label:
            continue
        program = target.rsplit("\\", 1)[0].rsplit("\\", 1)[-1].lower()
        backdoor = program in _ACCESSIBILITY
        context = label in _COM_CONTEXT
        alerts.append(
            make(
                HIJACK_PATH,
                host=event.host,
                actor=event.get("Image") or "unknown",
                target=program if program.endswith(".exe") else target.rsplit("\\", 1)[-1],
                summary=f"{label}: {event.get('Details', default='key created')[:80]}",
                severity="medium" if context and not backdoor else "",
                label="an accessibility-feature backdoor" if backdoor else "",
                evidence=[
                    f"{target} = {event.get('Details', default='(key created)')[:120]}",
                    f"written by {event.get('Image') or 'unknown'} as {event.get('User') or 'unknown'}",
                ],
                refs=[event.ref],
                first=event.time,
                last=event.time,
            )
        )
    return alerts


@analyzer
def wmi_subscriptions(ctx: Context) -> list:
    alerts = []
    events = [
        event
        for event in ctx.select("sysmon", 19, 20, 21)
        if "creat" in event.get("Operation", default="created").lower()
    ]
    for host, items in group(events, lambda event: event.host).items():
        lines = []
        for event in items:
            # Sysmon quotes and pads these values: ' "BotConsumer23"'
            data = {key: event.get(key).strip(' "') for key in _WMI_FIELDS}
            kind = {19: "filter", 20: "consumer", 21: "binding"}.get(event.eid, str(event.eid))
            if event.eid == 19:
                detail = f"{data['Name']}: {data['Query'][:100]}"
            elif event.eid == 20:
                detail = f"{data['Name']} ({data['Type']}): {(data['Destination'] or data['CommandLineTemplate'] or data['ScriptText'])[:120]}"
            else:
                detail = f"{data['Consumer']} <- {data['Filter']}"
            lines.append(f"{kind} {detail}")
        users = Counter(event.get("User").strip(' "') for event in items if event.get("User"))
        alerts.append(
            make(
                WMI_SUBSCRIPTION,
                host=host,
                summary=f"{len(items)} WMI subscription object(s) created",
                evidence=[*lines[:6], f"by {listing(users)}"],
                **timed(items, 6),
            )
        )
    return alerts


@analyzer
def accounts_created(ctx: Context) -> list:
    alerts = []
    additions = ctx.select("security", 4728, 4732, 4756)
    logons = Counter((event.host, event.target_user.lower()) for event in ctx.select("security", 4624))
    for (host, account), events in group(
        ctx.select("security", 4720), lambda event: (event.host, event.target_user.lower())
    ).items():
        lookalike = account.endswith("$")
        groups = [
            event.target_user
            for event in additions
            if event.host == host and account in event.get("MemberName", default=account).lower()
        ]
        used = logons.get((host, account), 0)
        label = (
            "computer-account lookalike"
            if lookalike
            else (f"then added to {groups[0]}" if groups else ("then logged on" if used else ""))
        )
        alerts.append(
            make(
                ACCOUNT_CREATED,
                host=host,
                actor=events[0].account,
                target=events[0].account,
                summary=f"account {events[0].account} created by {events[0].subject or 'unknown'}",
                severity="high" if lookalike else ("medium" if groups or used else ""),
                label=label,
                evidence=[
                    f"created by {events[0].subject or 'unknown'} at {events[0].time:%Y-%m-%d %H:%M:%S}",
                    f"Sid {events[0].get('TargetSid')}, UAC flags {events[0].get('NewUacValue', default='?')}",
                    *([f"then logged on {used} time(s)"] if used else []),
                ],
                refs=[event.ref for event in events[:4]],
                count=len(events),
                first=events[0].time,
                last=events[-1].time,
            )
        )
    return alerts


@analyzer
def privileged_groups(ctx: Context) -> list:
    alerts = []
    events = [
        event for event in ctx.select("security", 4728, 4732, 4756) if event.target_user.lower() in PRIVILEGED_GROUPS
    ]
    fresh = {(event.host, event.target_user.lower()) for event in ctx.select("security", 4720)}
    for (host, name), items in group(events, lambda event: (event.host, event.target_user.lower())).items():
        members = Counter(
            event.get("MemberName")
            if event.get("MemberName") not in {"", "-"}
            else f"SID {event.get('MemberSid', default='?')}"
            for event in items
        )
        added = len(items)
        new = any(
            event.host == host
            and event.get("MemberName").rsplit("\\", 1)[-1].lower() in {a for h, a in fresh if h == host}
            for event in items
        )
        alerts.append(
            make(
                PRIV_GROUP,
                host=host,
                target=items[0].target_user,
                summary=f"{added} member(s) added to {items[0].target_user}",
                severity="high" if name in TIER0 or new else "",
                label="a tier-zero group" if name in TIER0 else ("a freshly created account" if new else ""),
                evidence=[
                    f"members: {listing(members, 8)}",
                    f"added by {listing(Counter(event.subject for event in items))}",
                    route(items),
                ],
                **timed(items, 6),
            )
        )
    return alerts


@analyzer
def accounts_changed(ctx: Context) -> list:
    alerts = []
    changed = [
        event
        for event in ctx.select("security", 4722, 4724, 4725, 4726)
        if not (event.subject_user.lower() == "system" and well_known(event.target_user))
    ]
    for (host, account, eid), events in group(
        changed, lambda event: (event.host, event.target_user.lower(), event.eid)
    ).items():
        severity = "medium" if eid == 4726 else "low"
        label = ""
        if account == "krbtgt" and eid == 4724:
            severity, label = "critical", "krbtgt password reset"
        elif eid == 4726:
            label = "account deleted"
        alerts.append(
            make(
                ACCOUNT_CHANGED,
                host=host,
                actor=events[0].account,
                target=events[0].account,
                summary=f"{events[0].account} {_ACTIONS[eid]} by {events[0].subject or 'unknown'} ({len(events)} time(s))",
                severity=severity,
                label=label,
                evidence=[f"{_ACTIONS[eid]} by {listing(Counter(event.subject for event in events))}", route(events)],
                **timed(events, 4),
            )
        )
    return alerts


@analyzer
def sid_history(ctx: Context) -> list:
    alerts = []
    for (host, _account, eid), events in group(
        ctx.select("security", 4746, 4765, 4766), lambda event: (event.host, event.target_user.lower(), event.eid)
    ).items():
        alerts.append(
            make(
                SID_HISTORY,
                host=host,
                target=events[0].account,
                summary=f"{events[0].account} {_SID_ACTIONS[eid]} ({len(events)} time(s))",
                severity="medium" if eid != 4765 else "",
                evidence=[
                    f"source {events[0].get('SourceUserName')} ({events[0].get('SourceSid')})",
                    f"by {listing(Counter(event.subject for event in events))}",
                    route(events),
                ],
                **timed(events, 4),
            )
        )
    return alerts


_SID_ACTIONS = {
    4746: "had a SID History addition attempted",
    4765: "received a SID History entry",
    4766: "had a SID History entry removed",
}


@analyzer
def gpo_links(ctx: Context) -> list:
    alerts = []
    events = [
        event
        for event in ctx.select("security", 5136, 5137, 5141)
        if event.get("AttributeLDAPDisplayName").lower() == "gplink"
    ]
    for (host, object_dn), items in group(events, lambda event: (event.host, event.get("ObjectDN"))).items():
        alerts.append(
            make(
                GPO_LINK,
                host=host,
                target=object_dn,
                summary=f"GPO link on {object_dn} changed ({len(items)} time(s))",
                evidence=[
                    *[f"{event.get('AttributeValue')[:140]}" for event in items[:4]],
                    f"by {listing(Counter(event.subject for event in items))}",
                    route(items),
                ],
                **timed(items, 4),
            )
        )
    return alerts


_SAM = r"\sam\sam\domains\account\users"


@analyzer
def sam_written(ctx: Context) -> list:
    alerts = []
    events = [event for event in ctx.select("sysmon", 12, 13) if _SAM in event.get("TargetObject").lower()]
    for (host, writer), items in group(events, lambda event: (event.host, event.get("Image").lower())).items():
        through_api = basename(writer) == "lsass.exe"
        alerts.append(
            make(
                SAM_WRITE,
                host=host,
                actor=writer or "unknown",
                summary=f"{basename(writer) or 'a process'} wrote to the SAM {len(items)} time(s)",
                severity="low" if through_api else "",
                label="account names written through lsass" if through_api else "",
                evidence=[
                    *[
                        f"{event.get('TargetObject').rsplit('Domains', 1)[-1]} = {event.get('Details', default='(key created)')[:60]}"
                        for event in items[:6]
                    ],
                    f"run as {listing(Counter(event.get('User') for event in items if event.get('User')))}",
                ],
                **timed(items, 6),
            )
        )
    return alerts
